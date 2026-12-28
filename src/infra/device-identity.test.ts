// Covers SQLite device identity creation, migration boundaries, and crypto helpers.
import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  closeOpenClawStateDatabaseForTest,
  OPENCLAW_STATE_SCHEMA_VERSION,
} from "../state/openclaw-state-db.js";
import { withTempDir } from "../test-utils/temp-dir.js";
import { acquireDeviceIdentityCoordinator } from "./device-identity-coordinator.js";
import { normalizeLegacyDeviceIdentity } from "./device-identity-legacy.js";
import {
  generateStoredDeviceIdentity,
  type DeviceIdentityStoreOptions,
} from "./device-identity-store.js";
import { writeVersionZeroIdentity } from "./device-identity-v0.test-helpers.js";
import {
  deriveDeviceIdFromPublicKey,
  loadDeviceIdentityIfPresent,
  loadOrCreateDeviceIdentity,
  loadOrCreateProcessDeviceIdentity,
  normalizeDevicePublicKeyBase64Url,
  publicKeyRawBase64UrlFromPem,
  signDevicePayload,
  verifyDeviceSignature,
  type DeviceIdentity,
} from "./device-identity.js";
import { requireNodeSqlite } from "./node-sqlite.js";
import {
  detectLegacyDeviceIdentity,
  migrateLegacyDeviceIdentity,
} from "./state-migrations.device-identity.js";

const SWIFT_RAW_DEVICE_ID = "56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c";
const SWIFT_RAW_PUBLIC_KEY = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=";
const SWIFT_RAW_PRIVATE_KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="; // pragma: allowlist secret
const MISMATCHED_SWIFT_RAW_PRIVATE_KEY = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="; // pragma: allowlist secret

afterEach(() => {
  closeOpenClawStateDatabaseForTest();
});

function storeOptions(rootDir: string, identityKey?: string): DeviceIdentityStoreOptions {
  return {
    env: { ...process.env, OPENCLAW_STATE_DIR: rootDir },
    path: path.join(rootDir, "state", "openclaw.sqlite"),
    ...(identityKey ? { identityKey } : {}),
  };
}

function waitForChild(child: ChildProcess): Promise<DeviceIdentity> {
  let stdout = "";
  let stderr = "";
  child.stdout?.on("data", (chunk) => (stdout += String(chunk)));
  child.stderr?.on("data", (chunk) => (stderr += String(chunk)));
  return new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("close", (code, signal) => {
      if (code !== 0) {
        reject(new Error(`identity worker failed (${String(code ?? signal)}): ${stderr}`));
        return;
      }
      const resultLine = stdout.trim().split("\n").at(-1);
      if (!resultLine) {
        reject(new Error("identity worker produced no result"));
        return;
      }
      resolve(JSON.parse(resultLine) as DeviceIdentity);
    });
  });
}

async function runConcurrentIdentityLoads(rootDir: string): Promise<DeviceIdentity[]> {
  const startPath = path.join(rootDir, "identity-start");
  const moduleUrl = new URL("./device-identity.ts", import.meta.url).href;
  const workerSource = `
    import fs from "node:fs";
    const { loadOrCreateDeviceIdentity } = await import(process.env.OPENCLAW_IDENTITY_MODULE);
    fs.writeFileSync(process.env.OPENCLAW_IDENTITY_READY_PATH, "ready");
    const deadline = Date.now() + 15_000;
    while (!fs.existsSync(process.env.OPENCLAW_IDENTITY_START_PATH)) {
      if (Date.now() >= deadline) {
        throw new Error("timed out waiting for concurrent identity start");
      }
      await new Promise((resolve) => {
        setTimeout(resolve, 2);
      });
    }
    const identity = loadOrCreateDeviceIdentity({
      env: { ...process.env, OPENCLAW_STATE_DIR: process.env.OPENCLAW_IDENTITY_STATE_DIR },
      path: process.env.OPENCLAW_IDENTITY_DATABASE_PATH,
    });
    console.log(JSON.stringify(identity));
  `;
  const workers = [0, 1].map((index) => {
    const readyPath = path.join(rootDir, `identity-ready-${index}`);
    const child = spawn(
      process.execPath,
      ["--import", "tsx", "--input-type=module", "-e", workerSource],
      {
        env: {
          ...process.env,
          OPENCLAW_IDENTITY_DATABASE_PATH: path.join(rootDir, "state", "openclaw.sqlite"),
          OPENCLAW_IDENTITY_MODULE: moduleUrl,
          OPENCLAW_IDENTITY_READY_PATH: readyPath,
          OPENCLAW_IDENTITY_START_PATH: startPath,
          OPENCLAW_IDENTITY_STATE_DIR: rootDir,
        },
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    return { child, outcome: waitForChild(child), readyPath };
  });

  try {
    const deadline = Date.now() + 15_000;
    while (!workers.every((worker) => fs.existsSync(worker.readyPath))) {
      if (workers.some(({ child }) => child.exitCode !== null || child.signalCode !== null)) {
        break;
      }
      if (Date.now() >= deadline) {
        throw new Error("timed out waiting for concurrent identity workers");
      }
      await new Promise<void>((resolve) => {
        setTimeout(resolve, 2);
      });
    }
    fs.writeFileSync(startPath, "start");
    return await Promise.all(workers.map((worker) => worker.outcome));
  } finally {
    for (const { child } of workers) {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill();
      }
    }
    await Promise.allSettled(workers.map((worker) => worker.outcome));
  }
}

describe("device identity SQLite store", () => {
  it("serializes identity ownership with the shared SQLite coordinator", async () => {
    await withTempDir("openclaw-device-identity-coordinator-", async (rootDir) => {
      const databasePath = path.join(rootDir, "state", "openclaw.sqlite");
      const lockDir = path.join(rootDir, "locks");
      const first = acquireDeviceIdentityCoordinator({ databasePath, lockDir, busyTimeoutMs: 0 });
      try {
        expect(() =>
          acquireDeviceIdentityCoordinator({ databasePath, lockDir, busyTimeoutMs: 0 }),
        ).toThrow(/migration or creation already owns this state database/);
      } finally {
        first.release();
      }

      const next = acquireDeviceIdentityCoordinator({ databasePath, lockDir, busyTimeoutMs: 0 });
      next.release();

      fs.chmodSync(lockDir, 0o755);
      const secured = acquireDeviceIdentityCoordinator({ databasePath, lockDir, busyTimeoutMs: 0 });
      try {
        expect(fs.statSync(lockDir).mode & 0o077).toBe(0);
      } finally {
        secured.release();
      }

      const symlinkLockDir = path.join(rootDir, "symlink-locks");
      fs.symlinkSync(lockDir, symlinkLockDir);
      expect(() =>
        acquireDeviceIdentityCoordinator({
          databasePath,
          lockDir: symlinkLockDir,
          busyTimeoutMs: 0,
        }),
      ).toThrow(/real directory/);
    });
  });

  it("reads a missing database without creating files", async () => {
    await withTempDir("openclaw-device-identity-readonly-", async (rootDir) => {
      const options = storeOptions(rootDir);
      expect(loadDeviceIdentityIfPresent(options)).toBeNull();
      expect(fs.existsSync(options.path!)).toBe(false);
      expect(fs.existsSync(path.dirname(options.path!))).toBe(false);
    });
  });

  it("creates and reuses the primary identity in SQLite", async () => {
    await withTempDir("openclaw-device-identity-create-", async (rootDir) => {
      const options = storeOptions(rootDir);
      const created = loadOrCreateDeviceIdentity(options);
      const loaded = loadOrCreateDeviceIdentity(options);

      expect(loaded).toEqual(created);
      expect(loadDeviceIdentityIfPresent(options)).toEqual(created);
      expect(fs.existsSync(options.path!)).toBe(true);
      expect(fs.existsSync(path.join(rootDir, "identity", "device.json"))).toBe(false);
    });
  });

  it.each(["Ed25519", "ML-DSA-65"] as const)(
    "upgrades a version-zero identity database without replacing its %s identity",
    async (algorithm) => {
      await withTempDir("openclaw-device-identity-swift-db-", async (rootDir) => {
        const env = { OPENCLAW_STATE_DIR: rootDir };
        const options = { ...storeOptions(rootDir), env };
        const legacy = algorithm === "Ed25519";
        const expected = legacy
          ? normalizeLegacyDeviceIdentity({
              deviceId: SWIFT_RAW_DEVICE_ID,
              publicKey: SWIFT_RAW_PUBLIC_KEY,
              privateKey: SWIFT_RAW_PRIVATE_KEY,
              createdAtMs: 1_700_000_000_000,
            })
          : generateStoredDeviceIdentity(1_700_000_000_000, undefined, {
              allowPlaintextPrivateKey: true,
            });
        if (!expected) {
          throw new Error("Swift identity fixture must normalize");
        }
        writeVersionZeroIdentity(options.path!, expected);
        const load = () => loadOrCreateDeviceIdentity(options);
        if (legacy) {
          expect(load).toThrow(/invalid persisted device identity.*doctor --fix/);
        } else {
          expect(load().deviceId).toBe(expected.deviceId);
        }
        closeOpenClawStateDatabaseForTest();

        const migration = { stateDir: rootDir, env, doctorOnlyStateMigrations: true };
        const detected = detectLegacyDeviceIdentity(migration);
        expect(detected.hasLegacy).toBe(false);
        expect(detected.hasInvalidCanonical).toBe(true);
        const result = await migrateLegacyDeviceIdentity({ ...migration, detected });
        if (legacy) {
          expect(result.changes).toEqual([]);
          expect(result.warnings.join("\n")).toContain("preserved");
          expect(load).toThrow(/invalid persisted device identity.*doctor --fix/);
        } else {
          expect(result.warnings).toEqual([]);
          expect(result.changes.join("\n")).toContain("Upgraded authenticated wrapping");
          closeOpenClawStateDatabaseForTest();
          const reopened = load();
          expect(reopened.deviceId).toBe(expected.deviceId);
          expect(reopened.publicKeyPem).toBe(expected.publicKeyPem);
          expect(reopened.privateKeyPem === expected.privateKeyPem).toBe(true);
        }
        closeOpenClawStateDatabaseForTest();
        const { DatabaseSync } = requireNodeSqlite();
        const verified = new DatabaseSync(options.path!, { readOnly: true });
        try {
          expect(verified.prepare("PRAGMA user_version").get()).toEqual({
            user_version: OPENCLAW_STATE_SCHEMA_VERSION,
          });
          expect(
            verified
              .prepare("SELECT role, schema_version FROM schema_meta WHERE meta_key = 'primary'")
              .get(),
          ).toEqual({ role: "global", schema_version: OPENCLAW_STATE_SCHEMA_VERSION });
          expect(
            verified
              .prepare(`
                SELECT identity_key, device_id, created_at_ms,
                  public_key_pem = ? AS same_public,
                  private_key_pem = ? AS expected_private,
                  mldsa_private_key_pem IS NULL AS no_plain_copy,
                  mldsa_private_key_wrapped IS NOT NULL AS wrapped,
                  mldsa_private_key_wrap_key_id IS NOT NULL AS key_id_present
                FROM device_identities
              `)
              .all(expected.publicKeyPem, legacy ? expected.privateKeyPem : ""),
          ).toEqual([
            {
              identity_key: "primary",
              device_id: expected.deviceId,
              created_at_ms: expected.createdAtMs,
              same_public: 1,
              expected_private: 1,
              no_plain_copy: 1,
              wrapped: legacy ? 0 : 1,
              key_id_present: legacy ? 0 : 1,
            },
          ]);
        } finally {
          verified.close();
        }
      });
    },
  );

  it("keeps process identities cached by database path and identity key", async () => {
    await withTempDir("openclaw-device-identity-cache-", async (rootDir) => {
      const primaryOptions = storeOptions(rootDir);
      const secondaryOptions = storeOptions(rootDir, "secondary");
      const primary = loadOrCreateProcessDeviceIdentity(primaryOptions);
      const secondary = loadOrCreateProcessDeviceIdentity(secondaryOptions);

      expect(loadOrCreateProcessDeviceIdentity(primaryOptions)).toBe(primary);
      expect(loadOrCreateProcessDeviceIdentity(secondaryOptions)).toBe(secondary);
      expect(secondary.deviceId).not.toBe(primary.deviceId);

      const claimPath = path.join(rootDir, "identity", "device.json.doctor-importing");
      fs.mkdirSync(path.dirname(claimPath), { recursive: true });
      fs.writeFileSync(claimPath, "{}\n");
      expect(() => loadOrCreateProcessDeviceIdentity(primaryOptions)).toThrow(/doctor --fix/);
    });
  });

  it("returns one authoritative winner to concurrent creators", async () => {
    await withTempDir("openclaw-device-identity-concurrent-", async (rootDir) => {
      const [first, second] = await runConcurrentIdentityLoads(rootDir);

      expect(second).toEqual(first);
      expect(loadDeviceIdentityIfPresent(storeOptions(rootDir))).toEqual(first);
    });
  }, 30_000);

  it("fails closed for a corrupt persisted row", async () => {
    await withTempDir("openclaw-device-identity-corrupt-", async (rootDir) => {
      const options = storeOptions(rootDir);
      loadOrCreateDeviceIdentity(options);
      closeOpenClawStateDatabaseForTest();

      const sqlite = await import("node:sqlite");
      const databasePath = options.path;
      if (!databasePath) {
        throw new Error("The identity fixture must select a database path");
      }
      const database = new sqlite.DatabaseSync(databasePath);
      database
        .prepare("UPDATE device_identities SET device_id = ? WHERE identity_key = ?")
        .run("corrupt-device-id", "primary");
      const persistedRow = database
        .prepare("SELECT * FROM device_identities WHERE identity_key = ?")
        .get("primary");
      expect(persistedRow).toBeDefined();
      database.close();

      expect(() => loadDeviceIdentityIfPresent(options)).toThrow(
        /Cannot authenticate or decrypt device identity "primary"/,
      );
      expect(() => loadOrCreateDeviceIdentity(options)).toThrow(
        /Cannot authenticate or decrypt device identity "primary"/,
      );
      const preservedDatabase = new sqlite.DatabaseSync(databasePath, { readOnly: true });
      try {
        expect(
          preservedDatabase
            .prepare("SELECT * FROM device_identities WHERE identity_key = ?")
            .get("primary"),
        ).toEqual(persistedRow);
      } finally {
        preservedDatabase.close();
      }
    });
  });

  it.each(["device.json", "device.json.doctor-importing", "device.json.native-importing"])(
    "blocks SQLite access while legacy %s may exist",
    async (legacyName) => {
      await withTempDir("openclaw-device-identity-legacy-", async (rootDir) => {
        const options = storeOptions(rootDir);
        const legacyPath = path.join(rootDir, "identity", legacyName);
        fs.mkdirSync(path.dirname(legacyPath), { recursive: true });
        fs.writeFileSync(legacyPath, "{}\n");

        expect(() => loadDeviceIdentityIfPresent(options)).toThrow(/doctor --fix/);
        expect(() => loadOrCreateDeviceIdentity(options)).toThrow(/doctor --fix/);
        expect(fs.existsSync(options.path!)).toBe(false);
      });
    },
  );

  it.each([
    ["canonical", (rootDir: string) => path.join(rootDir, "state", "openclaw.sqlite")],
    ["arbitrary", (rootDir: string) => path.join(rootDir, "identity-state.sqlite")],
  ])("derives the legacy root from an explicit %s database path", async (_label, dbPath) => {
    await withTempDir("openclaw-device-identity-explicit-path-", async (rootDir) => {
      const legacyPath = path.join(rootDir, "identity", "device.json");
      fs.mkdirSync(path.dirname(legacyPath), { recursive: true });
      fs.writeFileSync(legacyPath, "{}\n");

      expect(() => loadOrCreateDeviceIdentity({ path: dbPath(rootDir) })).toThrow(/doctor --fix/);
    });
  });
});

describe("legacy Ed25519 identity retirement input normalization", () => {
  it("normalizes valid Node PEM material and derives its canonical device id", () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
    const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" });
    const expectedLegacyDeviceId = crypto
      .createHash("sha256")
      .update(publicKey.export({ type: "spki", format: "der" }).subarray(-32))
      .digest("hex");
    const normalized = normalizeLegacyDeviceIdentity({
      version: 1,
      deviceId: "stale-device-id",
      publicKeyPem,
      privateKeyPem,
      createdAtMs: 1_700_000_000_000,
    });

    expect(normalized).toMatchObject({
      deviceId: expectedLegacyDeviceId,
      publicKeyPem,
      privateKeyPem,
      createdAtMs: 1_700_000_000_000,
    });
  });

  it("converts valid Swift raw-key material to PEM", () => {
    const normalized = normalizeLegacyDeviceIdentity({
      deviceId: SWIFT_RAW_DEVICE_ID,
      publicKey: SWIFT_RAW_PUBLIC_KEY,
      privateKey: SWIFT_RAW_PRIVATE_KEY,
      createdAtMs: 1_700_000_000_000,
    });

    expect(normalized?.deviceId).toBe(SWIFT_RAW_DEVICE_ID);
    expect(normalized?.createdAtMs).toBe(1_700_000_000_000);
    expect(crypto.createPublicKey(normalized?.publicKeyPem ?? "").asymmetricKeyType).toBe(
      "ed25519",
    );
    expect(crypto.createPrivateKey(normalized?.privateKeyPem ?? "").asymmetricKeyType).toBe(
      "ed25519",
    );
  });

  it("rejects mismatched or malformed legacy key material", () => {
    expect(
      normalizeLegacyDeviceIdentity({
        deviceId: SWIFT_RAW_DEVICE_ID,
        publicKey: SWIFT_RAW_PUBLIC_KEY,
        privateKey: MISMATCHED_SWIFT_RAW_PRIVATE_KEY,
        createdAtMs: 1_700_000_000_000,
      }),
    ).toBeNull();
    expect(
      normalizeLegacyDeviceIdentity({
        version: 1,
        deviceId: SWIFT_RAW_DEVICE_ID,
        publicKeyPem: "not-a-key",
        privateKeyPem: "not-a-key",
        createdAtMs: Number.NaN,
      }),
    ).toBeNull();
  });
});

describe("device identity crypto helpers", () => {
  it("normalizes ML-DSA-65 wire keys and verifies a UTF-8 product payload", async () => {
    await withTempDir("openclaw-device-identity-crypto-", async (rootDir) => {
      const identity = loadOrCreateDeviceIdentity(storeOptions(rootDir));
      const publicKeyRaw = publicKeyRawBase64UrlFromPem(identity.publicKeyPem);
      const standardBase64 = Buffer.from(publicKeyRaw, "base64url").toString("base64");
      const payload = JSON.stringify({ action: "system.run", note: "中文 🦞", ts: 1234 });
      const signature = signDevicePayload(identity.privateKeyPem, payload);

      expect(normalizeDevicePublicKeyBase64Url(identity.publicKeyPem)).toBe(publicKeyRaw);
      expect(normalizeDevicePublicKeyBase64Url(standardBase64)).toBe(publicKeyRaw);
      expect(normalizeDevicePublicKeyBase64Url(standardBase64 + "=")).toBe(publicKeyRaw);
      expect(deriveDeviceIdFromPublicKey(publicKeyRaw)).toBe(identity.deviceId);
      expect(Buffer.from(signature, "base64url")).toHaveLength(3309);
      expect(verifyDeviceSignature(identity.publicKeyPem, payload, signature)).toBe(true);
      expect(verifyDeviceSignature(publicKeyRaw, payload, signature)).toBe(true);
      expect(verifyDeviceSignature(publicKeyRaw, payload + "!", signature)).toBe(false);
    });
  });
});
