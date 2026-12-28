import { generateKeyPairSync } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { afterEach, it, expect } from "vitest";
import {
  openOpenClawStateDatabase,
  closeOpenClawStateDatabaseForTest,
} from "../state/openclaw-state-db.js";
import { withTempDir } from "../test-utils/temp-dir.js";
import { storeDeviceAuthToken, loadDeviceAuthTokens } from "./device-auth-store.js";
import { normalizeLegacyDeviceIdentity } from "./device-identity-legacy.js";
import { writeVersionZeroIdentity } from "./device-identity-v0.test-helpers.js";
import {
  loadOrCreateDeviceIdentity,
  verifyDeviceSignature,
  signDevicePayload,
  publicKeyRawBase64UrlFromPem,
} from "./device-identity.js";
import {
  requestDevicePairing,
  approveDevicePairing,
  verifyDeviceToken,
  getPairedDevice,
} from "./device-pairing.js";
import { retireLegacySqliteDevice } from "./state-migrations.device-identity-sqlite.js";

afterEach(() => closeOpenClawStateDatabaseForTest());

function withPrimary(run: (stateDir: string, id: string, file: string) => Promise<void>) {
  return withTempDir("openclaw-retire-", async (stateDir) => {
    const keys = generateKeyPairSync("ed25519");
    const legacy = normalizeLegacyDeviceIdentity({
      version: 1,
      deviceId: "fixture",
      publicKeyPem: keys.publicKey.export({ type: "spki", format: "pem" }),
      privateKeyPem: keys.privateKey.export({ type: "pkcs8", format: "pem" }),
      createdAtMs: 1_700_000_000_000,
    });
    if (!legacy) {
      throw new Error("Invalid fixture");
    }
    const file = path.join(stateDir, "state", "openclaw.sqlite");
    writeVersionZeroIdentity(file, legacy);
    await run(stateDir, legacy.deviceId, file);
  });
}

it("inspects v0 without upgrading and rejects a wrong ID or competing file claim", async () => {
  await withPrimary(async (stateDir, id, file) => {
    const env = { OPENCLAW_STATE_DIR: stateDir };
    const before = fs.readFileSync(file);
    const report = await retireLegacySqliteDevice("inspect", env);
    expect(report.changes.join(" ")).toContain(id);
    expect(report.changes.join(" ")).not.toContain("PRIVATE KEY");
    expect((await retireLegacySqliteDevice("0".repeat(64), env)).warnings).toHaveLength(1);
    fs.mkdirSync(path.join(stateDir, "identity"));
    fs.writeFileSync(path.join(stateDir, "identity", "device.json.native-importing"), "busy");
    expect((await retireLegacySqliteDevice(id, env)).warnings).toHaveLength(1);
    expect(fs.readFileSync(file).equals(before)).toBe(true);
    expect(fs.existsSync(path.join(stateDir, "wrap-key.b64"))).toBe(false);
  });
});

it("archives v0 once, reopens with a fresh signing key and refuses stale confirmation", async () => {
  await withPrimary(async (stateDir, id) => {
    const env = { OPENCLAW_STATE_DIR: stateDir };
    const result = await retireLegacySqliteDevice(id, env);
    expect(result.warnings).toEqual([]);
    const fresh = loadOrCreateDeviceIdentity({ env });
    expect(fresh.deviceId).not.toBe(id);
    expect(result.changes.join(" ")).toContain(fresh.deviceId);
    const { db } = openOpenClawStateDatabase({ env });
    const row = db.prepare("SELECT * FROM retired_device_identities").get();
    expect(row?.legacy_device_id).toBe(id);
    expect(row?.replacement_device_id).toBe(fresh.deviceId);
    expect(String(row?.wrapped_identity)).not.toContain("PRIVATE KEY");
    closeOpenClawStateDatabaseForTest();
    const reloaded = loadOrCreateDeviceIdentity({ env });
    expect(reloaded.deviceId).toBe(fresh.deviceId);
    expect(
      verifyDeviceSignature(
        fresh.publicKeyPem,
        "test",
        signDevicePayload(reloaded.privateKeyPem, "test"),
      ),
    ).toBe(true);
    expect((await retireLegacySqliteDevice("inspect", env)).changes.join(" ")).toContain(
      "Verified encrypted archive",
    );
    expect((await retireLegacySqliteDevice(id, env)).warnings).toHaveLength(1);
    expect(loadOrCreateDeviceIdentity({ env }).deviceId).toBe(fresh.deviceId);
    const reopened = openOpenClawStateDatabase({ env }).db;
    reopened.exec("UPDATE retired_device_identities SET retired_at_ms=retired_at_ms+1");
    expect((await retireLegacySqliteDevice("inspect", env)).warnings).toHaveLength(1);
    reopened.exec("DELETE FROM device_identities");
    closeOpenClawStateDatabaseForTest();
    const key = path.join(stateDir, "wrap-key.b64");
    fs.unlinkSync(key);
    expect(() => loadOrCreateDeviceIdentity({ env })).toThrow(/wrapping key/);
    expect(fs.existsSync(key)).toBe(false);
  });
});
it("allows one concurrent retirement and never overwrites its archive on a stale restore", async () => {
  await withPrimary(async (stateDir, id) => {
    const env = { OPENCLAW_STATE_DIR: stateDir };
    const { db } = openOpenClawStateDatabase({ env });
    db.exec("CREATE TEMP TABLE old_primary AS SELECT * FROM device_identities");
    const results = await Promise.all([
      retireLegacySqliteDevice(id, env),
      retireLegacySqliteDevice(id, env),
    ]);
    expect(results.filter((result) => result.warnings.length === 0)).toHaveLength(1);
    const archive = () => db.prepare("SELECT * FROM retired_device_identities").all();
    const before = archive();
    expect(before).toHaveLength(1);
    const fresh = loadOrCreateDeviceIdentity({ env });
    expect(fresh.deviceId).toBe(before[0]?.replacement_device_id);
    db.exec(
      "DELETE FROM device_identities; INSERT INTO device_identities SELECT * FROM old_primary",
    );
    expect((await retireLegacySqliteDevice(id, env)).warnings).toHaveLength(1);
    expect(archive()).toEqual(before);
    expect(db.prepare("SELECT device_id FROM device_identities").get()?.device_id).toBe(id);
  });
});

it.each([
  "stale id",
  "mismatched keys",
  "mixed row",
  "blocked sibling",
  "update abort",
  "archive lost",
  "unexpected grant",
] as const)("preserves the original primary on %s", async (mode) => {
  await withPrimary(async (stateDir, id) => {
    const env = { OPENCLAW_STATE_DIR: stateDir };
    const { db } = openOpenClawStateDatabase({ env });
    const now = () => db.prepare("SELECT * FROM device_identities").all();
    if (mode === "stale id") {
      db.exec("UPDATE device_identities SET device_id='stale'");
    }
    if (mode === "mismatched keys") {
      const key = generateKeyPairSync("ed25519").privateKey.export({
        type: "pkcs8",
        format: "pem",
      });
      db.prepare("UPDATE device_identities SET private_key_pem=?").run(key);
    }
    if (mode === "mixed row") {
      db.exec("UPDATE device_identities SET mldsa_private_key_wrap_key_id='original'");
    }
    if (mode === "blocked sibling") {
      db.exec(
        "INSERT INTO device_identities(identity_key,device_id,public_key_pem,private_key_pem,created_at_ms,updated_at_ms) VALUES('other','broken','','',0,0)",
      );
    }
    if (mode === "update abort") {
      db.exec(
        "CREATE TRIGGER stop_update BEFORE UPDATE ON device_identities BEGIN SELECT RAISE(ABORT,'stop'); END",
      );
    }
    if (mode === "archive lost") {
      db.exec(
        "CREATE TRIGGER lose_archive AFTER UPDATE ON device_identities BEGIN DELETE FROM retired_device_identities; END",
      );
    }
    if (mode === "unexpected grant") {
      db.exec(
        "CREATE TRIGGER grant_token AFTER UPDATE ON device_identities BEGIN INSERT INTO device_auth_tokens(device_id,role,token,scopes_json,updated_at_ms) VALUES(NEW.device_id,'operator','test','[]',1); END",
      );
    }
    const before = now();
    const result = await retireLegacySqliteDevice(id, env);
    expect(result.warnings).toHaveLength(1);
    expect(result.changes).toEqual([]);
    expect(now()).toEqual(before);
    expect(db.prepare("SELECT * FROM device_auth_tokens").all()).toEqual([]);
    expect(
      db.prepare("SELECT name FROM sqlite_master WHERE name='retired_device_identities'").get(),
    ).toBeUndefined();
  });
});

it("keeps old credentials isolated before and after separate approval", async () => {
  await withPrimary(async (stateDir, id) => {
    const env = { OPENCLAW_STATE_DIR: stateDir };
    const role = "operator";
    const scopes = ["operator.read"];
    const approve = async (deviceId: string, publicKey: string) => {
      const pending = await requestDevicePairing({ deviceId, publicKey, role, scopes }, stateDir);
      const result = await approveDevicePairing(
        pending.request.requestId,
        { callerScopes: scopes },
        stateDir,
      );
      expect(result?.status).toBe("approved");
      const token = (await getPairedDevice(deviceId, stateDir))?.tokens?.operator?.token;
      if (!token) {
        throw new Error("missing token");
      }
      return token;
    };
    const { db } = openOpenClawStateDatabase({ env });
    const oldToken = await approve(
      id,
      String(db.prepare("SELECT public_key_pem FROM device_identities").get()?.public_key_pem),
    );
    storeDeviceAuthToken({ deviceId: id, role, scopes, token: oldToken, env });
    const oldPair = await getPairedDevice(id, stateDir);
    expect((await retireLegacySqliteDevice(id, env)).warnings).toEqual([]);
    const fresh = loadOrCreateDeviceIdentity({ env });
    expect(await getPairedDevice(fresh.deviceId, stateDir)).toBeNull();
    expect(loadDeviceAuthTokens({ deviceId: fresh.deviceId, env })).toEqual([]);
    const verify = (token: string) =>
      verifyDeviceToken({ deviceId: fresh.deviceId, role, scopes, token, baseDir: stateDir });
    expect(await verify(oldToken)).toMatchObject({ ok: false, reason: "device-not-paired" });
    const newToken = await approve(
      fresh.deviceId,
      publicKeyRawBase64UrlFromPem(fresh.publicKeyPem),
    );
    expect(await verify(oldToken)).toMatchObject({ ok: false, reason: "token-mismatch" });
    expect((await verify(newToken)).ok).toBe(true);
    expect(await getPairedDevice(id, stateDir)).toEqual(oldPair);
    expect(loadDeviceAuthTokens({ deviceId: id, env })[0]?.token === oldToken).toBe(true);
  });
});
