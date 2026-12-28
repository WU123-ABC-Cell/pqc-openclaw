// Gateway/device ML-DSA-65 (FIPS 204) identity API backed by canonical shared
// SQLite state.
//
// PQC fork: every sign/verify/fingerprint call below uses ML-DSA-65 — there
// is no Ed25519 fallback by design (per the fork's PQC direction). The Ed25519
// helpers in ed25519-signature.ts are kept for the dual-sign transitional API
// only and are NOT exposed here.
//
// `DeviceIdentity.publicKeyPem` / `privateKeyPem` carry ML-DSA-65 material
// tagged with the MLDSA65-PUBLIC-KEY: / MLDSA65-SECRET-KEY: wire prefix (see
// mldsa65-key-storage.ts). They are stored verbatim in the corresponding
// SQLite TEXT columns and round-trip without conversion.
import fs from "node:fs";
import path from "node:path";
import { resolveStateDir } from "../config/paths.js";
import {
  encodeBase64UrlKey,
  FileKeyring,
  generateWrappingKey,
  getDefaultKeyringFromEnv,
  preflightWrappingKeyProviderReadOnly,
  type WrappingKeyProviderPreflight,
} from "../security/keyring-provider.js";
import {
  assertPrivateWindowsWrapKeyDirectory,
  assertPrivateWindowsWrapKeyFile,
} from "../security/windows-wrap-key-acl.js";
import { withExistingOpenClawStateDatabaseReadOnly } from "../state/openclaw-state-db-readonly.js";
import { resolveOpenClawStateSqlitePath } from "../state/openclaw-state-db.paths.js";
import { acquireDeviceIdentityCoordinator } from "./device-identity-coordinator.js";
import {
  generateStoredDeviceIdentity,
  insertStoredDeviceIdentityIfAbsent,
  PRIMARY_DEVICE_IDENTITY_KEY,
  preflightDeviceIdentityPopulationReadOnly,
  readStoredDeviceIdentity,
  readStoredDeviceIdentityReadOnly,
  resolveDeviceIdentityStore,
  type DeviceIdentity,
  type DeviceIdentityPopulationPreflight,
  type DeviceIdentityStoreOptions,
  type StoredDeviceIdentity,
} from "./device-identity-store.js";
import { pruneMapToMaxSize } from "./map-size.js";
import {
  decodeMlDsa65PublicKey,
  decodeMlDsa65SecretKey,
  fingerprintMlDsa65PublicKey,
  isMlDsa65PublicKey,
  isMlDsa65SecretKey,
  MLDSA65_PUBLIC_KEY_LENGTH,
  signMlDsa65Payload as signMlDsa65PayloadRaw,
  verifyMlDsa65Signature as verifyMlDsa65SignatureRaw,
} from "./mldsa65-key-storage.js";

export type { DeviceIdentity } from "./device-identity-store.js";

const LEGACY_DEVICE_IDENTITY_RELATIVE_PATH = path.join("identity", "device.json");
const DOCTOR_CLAIM_SUFFIX = ".doctor-importing";
const NATIVE_CLAIM_SUFFIX = ".native-importing";

class DeviceIdentityMigrationRequiredError extends Error {
  constructor(filePath: string) {
    super(
      `Legacy device identity exists at ${filePath}. Run "openclaw doctor --fix" before starting the gateway or connecting this client.`,
    );
    this.name = "DeviceIdentityMigrationRequiredError";
  }
}

function toDeviceIdentity(stored: StoredDeviceIdentity): DeviceIdentity {
  return {
    deviceId: stored.deviceId,
    publicKeyPem: stored.publicKeyPem,
    privateKeyPem: stored.privateKeyPem,
  };
}

function pathMayExist(filePath: string): boolean {
  try {
    fs.lstatSync(filePath);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== "ENOENT";
  }
}

function resolveLegacyStateDir(options: DeviceIdentityStoreOptions): string {
  if (options.env?.OPENCLAW_STATE_DIR?.trim()) {
    return resolveStateDir(options.env);
  }
  if (options.path) {
    const databaseDir = path.dirname(path.resolve(options.path));
    return path.basename(databaseDir) === "state" ? path.dirname(databaseDir) : databaseDir;
  }
  return resolveStateDir(options.env ?? process.env);
}

/** Exact retired file owned by Doctor migration code. */
function resolveLegacyDeviceIdentityPath(options: DeviceIdentityStoreOptions = {}): string {
  return path.join(resolveLegacyStateDir(options), LEGACY_DEVICE_IDENTITY_RELATIVE_PATH);
}

function assertNoPendingLegacyIdentity(options: DeviceIdentityStoreOptions): void {
  const { identityKey } = resolveDeviceIdentityStore(options);
  if (identityKey !== PRIMARY_DEVICE_IDENTITY_KEY) {
    return;
  }
  const legacyPath = resolveLegacyDeviceIdentityPath(options);
  if (
    // Claims first, source last: both migration owners restore claim -> source atomically.
    pathMayExist(`${legacyPath}${DOCTOR_CLAIM_SUFFIX}`) ||
    pathMayExist(`${legacyPath}${NATIVE_CLAIM_SUFFIX}`) ||
    pathMayExist(legacyPath)
  ) {
    throw new DeviceIdentityMigrationRequiredError(legacyPath);
  }
}

function withDeviceIdentityCoordinator<T>(
  options: DeviceIdentityStoreOptions,
  operation: (
    resolved: ReturnType<typeof resolveDeviceIdentityStore>,
    resolvedOptions: DeviceIdentityStoreOptions,
  ) => T,
): T {
  const resolved = resolveDeviceIdentityStore(options);
  const resolvedOptions: DeviceIdentityStoreOptions = {
    ...options,
    path: resolved.databasePath,
    identityKey: resolved.identityKey,
  };
  const coordinator = acquireDeviceIdentityCoordinator({
    databasePath: resolved.databasePath,
    // Custom database paths must use the same state owner as wrapping and migration.
    env: { ...(options.env ?? process.env), OPENCLAW_STATE_DIR: resolveLegacyStateDir(options) },
  });
  let result: T;
  try {
    result = operation(resolved, resolvedOptions);
  } catch (operationError) {
    try {
      coordinator.release();
    } catch (releaseError) {
      const aggregateError = new AggregateError(
        [operationError, releaseError],
        "device identity operation and coordinator release both failed",
        { cause: releaseError },
      );
      throw aggregateError;
    }
    throw operationError;
  }
  coordinator.release();
  return result;
}

function resolveFallbackFileKeyring(
  options: DeviceIdentityStoreOptions,
  create: boolean,
): FileKeyring {
  const stateDir = resolveLegacyStateDir(options);
  const keyPath = path.join(stateDir, "wrap-key.b64");
  if (create) {
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  }
  assertPrivateWindowsWrapKeyDirectory(stateDir);
  // Diagnostics use the same key selection and permission policy as signing,
  // but must never generate a key or attempt filesystem writes.
  if (create && !pathMayExist(keyPath)) {
    // A missing key file can be a recovery incident. Inspect every identity,
    // including non-primary rows, before creating a new key that could be
    // mistaken for the one protecting the existing ciphertext.
    let hasWrappedIdentity: boolean;
    try {
      const databasePath = path.resolve(
        options.path ?? resolveOpenClawStateSqlitePath(options.env ?? process.env),
      );
      // ENOENT on the database itself can hide a dangling parent symlink.
      // Walk to the first existing component before treating the path as fresh.
      let existingComponent = databasePath;
      while (true) {
        try {
          if (fs.lstatSync(existingComponent).isSymbolicLink()) {
            // A resolved alias is safe to inspect; a dangling one must not look like fresh state.
            try {
              fs.realpathSync.native(existingComponent);
            } catch (cause) {
              throw new Error("state database path contains an unresolved symbolic link", {
                cause,
              });
            }
          }
          break;
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
            throw error;
          }
          const parent = path.dirname(existingComponent);
          if (parent === existingComponent) {
            break;
          }
          existingComponent = parent;
        }
      }
      hasWrappedIdentity =
        withExistingOpenClawStateDatabaseReadOnly(({ db }) => {
          // An encrypted retirement archive still needs its original key even if the active row is lost.
          if (
            db
              .prepare(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'retired_device_identities'",
              )
              .get() &&
            db.prepare("SELECT 1 FROM retired_device_identities LIMIT 1").get()
          ) {
            return true;
          }
          const table = db
            .prepare(
              "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'device_identities'",
            )
            .get();
          if (!table) {
            return false;
          }
          const columns = new Set(
            (db.prepare("PRAGMA table_info(device_identities)").all() as { name: string }[]).map(
              (column) => column.name,
            ),
          );
          const wrappedColumns = ["mldsa_private_key_wrapped", "mldsa_private_key_wrap_key_id"];
          if (wrappedColumns.every((column) => !columns.has(column))) {
            const legacyColumns = [
              "identity_key",
              "device_id",
              "public_key_pem",
              "private_key_pem",
              "created_at_ms",
              "updated_at_ms",
            ];
            if (
              columns.size === legacyColumns.length &&
              legacyColumns.every((c) => columns.has(c))
            ) {
              return false;
            }
          }
          if (!wrappedColumns.every((column) => columns.has(column))) {
            throw new Error("unrecognized device identity table schema");
          }
          return Boolean(
            db
              .prepare(
                "SELECT 1 FROM device_identities WHERE mldsa_private_key_wrapped IS NOT NULL OR mldsa_private_key_wrap_key_id IS NOT NULL LIMIT 1",
              )
              .get(),
          );
        }, options) ?? false;
    } catch (error) {
      throw new Error(
        `Cannot create a replacement device identity wrapping key: existing state could not be inspected. Restore the original key at ${keyPath}.`,
        { cause: error },
      );
    }
    if (hasWrappedIdentity) {
      throw new Error(
        `Cannot create a replacement device identity wrapping key: encrypted identities already exist. Restore the original key at ${keyPath}.`,
      );
    }
  }
  if (create) {
    try {
      fs.writeFileSync(keyPath, encodeBase64UrlKey(generateWrappingKey()), {
        encoding: "utf8",
        flag: "wx",
        mode: 0o600,
      });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") {
        throw error;
      }
    }
  }
  const keyStat = fs.lstatSync(keyPath);
  if (!keyStat.isFile() || keyStat.isSymbolicLink()) {
    throw new Error(`Refusing unsafe device identity wrapping-key path: ${keyPath}`);
  }
  if (process.platform !== "win32" && (keyStat.mode & 0o077) !== 0) {
    throw new Error(`Refusing device identity wrapping key with unsafe permissions: ${keyPath}`);
  }
  assertPrivateWindowsWrapKeyFile(keyPath);
  return new FileKeyring(
    keyPath,
    options.env?.OPENCLAW_WRAP_KEY_ID ?? process.env.OPENCLAW_WRAP_KEY_ID ?? "file-keyring",
  );
}

export function resolveDeviceIdentityWrappingOptions(
  options: DeviceIdentityStoreOptions,
  createFallback: boolean,
): DeviceIdentityStoreOptions {
  if (options.wrappingKeyProvider) {
    return options;
  }
  const defaultKeyring = getDefaultKeyringFromEnv(options.env ?? process.env);
  if (defaultKeyring) {
    return { ...options, wrappingKeyProvider: defaultKeyring };
  }
  const fallbackPath = path.join(resolveLegacyStateDir(options), "wrap-key.b64");
  if (!createFallback && !pathMayExist(fallbackPath)) {
    return options;
  }
  return { ...options, wrappingKeyProvider: resolveFallbackFileKeyring(options, createFallback) };
}

/** Read-only snapshot of both existing identities and the current new-write key path. */
export async function preflightDeviceIdentityReadinessReadOnly(
  options: Omit<DeviceIdentityStoreOptions, "identityKey"> = {},
): Promise<{
  population: DeviceIdentityPopulationPreflight;
  provider: WrappingKeyProviderPreflight;
}> {
  let resolvedOptions = options;
  let provider: WrappingKeyProviderPreflight;
  try {
    resolvedOptions = resolveDeviceIdentityWrappingOptions(options, false);
    provider = preflightWrappingKeyProviderReadOnly(resolvedOptions.wrappingKeyProvider);
  } catch {
    provider = { status: "blocked", reason: "provider-error" };
  }
  return {
    population: await preflightDeviceIdentityPopulationReadOnly(resolvedOptions),
    provider,
  };
}

function loadOrCreateDeviceIdentityOwned(options: DeviceIdentityStoreOptions): DeviceIdentity {
  assertNoPendingLegacyIdentity(options);
  // M5.5 auto-inject: when the caller didn't supply a wrapping keyring
  // and `OPENCLAW_WRAP_KEY_FILE` (+ optional `OPENCLAW_WRAP_KEY_ID`) is
  // set in the environment, resolve the default keyring here so the
  // device-identity store can wrap / unwrap private keys automatically.
  // The resolved `FileKeyring` is cached at module level in
  // `keyring-provider.ts`, so its internal `cachedKey` is reused and
  // repeated `getActiveKey()` calls during startup are memory lookups
  // (replaces the per-call `readFileSync + chmodSync + base64.decode`
  // pattern of the M5.5 v1/v2 runtime patches).
  const resolvedOptions = resolveDeviceIdentityWrappingOptions(options, true);
  const existing = readStoredDeviceIdentity(resolvedOptions);
  if (existing) {
    return toDeviceIdentity(existing);
  }

  // Generate outside the write transaction. The transaction rereads the row
  // before inserting so concurrent runtimes converge on one authoritative key.
  // Pass `resolvedOptions.wrappingKeyProvider` so the M5.5 auto-inject
  // path actually wraps the freshly generated secret; without this the
  // candidate would be plaintext and `insertStoredDeviceIdentityIfAbsent`
  // would persist a plaintext row even though the keyring is configured.
  const candidate = generateStoredDeviceIdentity(Date.now(), resolvedOptions.wrappingKeyProvider, {
    identityKey: resolvedOptions.identityKey,
  });
  return toDeviceIdentity(insertStoredDeviceIdentityIfAbsent(candidate, resolvedOptions));
}

/** Load a valid canonical identity or atomically create its SQLite row. */
export function loadOrCreateDeviceIdentity(
  options: DeviceIdentityStoreOptions = {},
): DeviceIdentity {
  return withDeviceIdentityCoordinator(options, (_resolved, resolvedOptions) =>
    loadOrCreateDeviceIdentityOwned(resolvedOptions),
  );
}

const processDeviceIdentities = new Map<string, DeviceIdentity>();
const MAX_PROCESS_DEVICE_IDENTITIES = 32;

/** Keep one authoritative identity stable for the lifetime of a state-dir process. */
export function loadOrCreateProcessDeviceIdentity(
  options: DeviceIdentityStoreOptions = {},
): DeviceIdentity {
  return withDeviceIdentityCoordinator(options, (resolved, resolvedOptions) => {
    assertNoPendingLegacyIdentity(resolvedOptions);
    const cacheKey = `${resolved.databasePath}\0${resolved.identityKey}`;
    const cached = processDeviceIdentities.get(cacheKey);
    if (cached) {
      return cached;
    }
    const identity = loadOrCreateDeviceIdentityOwned(resolvedOptions);
    pruneMapToMaxSize(processDeviceIdentities, MAX_PROCESS_DEVICE_IDENTITIES - 1);
    processDeviceIdentities.set(cacheKey, identity);
    return identity;
  });
}

/** Load a valid persisted identity without creating or mutating SQLite state. */
export function loadDeviceIdentityIfPresent(
  options: DeviceIdentityStoreOptions = {},
): DeviceIdentity | null {
  return withDeviceIdentityCoordinator(options, (_resolved, resolvedOptions) => {
    assertNoPendingLegacyIdentity(resolvedOptions);
    const stored = readStoredDeviceIdentityReadOnly(
      resolveDeviceIdentityWrappingOptions(resolvedOptions, false),
    );
    return stored ? toDeviceIdentity(stored) : null;
  });
}

/** Sign a UTF-8 payload with an ML-DSA-65 secret key (the `MLDSA65-SECRET-KEY:`
 *  prefixed base64url string stored in `DeviceIdentity.privateKeyPem`).
 *  Returns a base64url-encoded 3309-byte FIPS 204 signature. */
export function signDevicePayload(privateKeyPem: string, payload: string): string {
  if (!isMlDsa65SecretKey(privateKeyPem)) {
    throw new Error(
      "Device identity private key is not in MLDSA65-SECRET-KEY: format; " +
        "this fork stores ML-DSA-65 only (no Ed25519 fallback).",
    );
  }
  const secretKey = decodeMlDsa65SecretKey(privateKeyPem);
  return signMlDsa65PayloadRaw(secretKey, payload);
}

function decodeDevicePublicKey(publicKey: string): Uint8Array | null {
  try {
    if (isMlDsa65PublicKey(publicKey)) {
      return decodeMlDsa65PublicKey(publicKey);
    }
    const value = publicKey.trim();
    const padding = value.match(/=+$/)?.[0] ?? "";
    const unpadded = value
      .slice(0, value.length - padding.length)
      .replaceAll("+", "-")
      .replaceAll("/", "_");
    if (padding.length > 2 || !/^[A-Za-z0-9_-]+$/.test(unpadded)) {
      return null;
    }
    const raw = new Uint8Array(Buffer.from(unpadded, "base64url"));
    if (
      raw.length !== MLDSA65_PUBLIC_KEY_LENGTH ||
      Buffer.from(raw).toString("base64url") !== unpadded
    ) {
      return null;
    }
    return raw;
  } catch {
    return null;
  }
}

/** Normalize stored or wire-format ML-DSA-65 public keys to canonical raw base64url. */
export function normalizeDevicePublicKeyBase64Url(publicKey: string): string | null {
  const raw = decodeDevicePublicKey(publicKey);
  return raw ? Buffer.from(raw).toString("base64url") : null;
}

/** Derive the stable 64-hex-char device id (SHA-256 of the raw 1952-byte
 *  ML-DSA-65 public key) from stored or wire-format key material. */
export function deriveDeviceIdFromPublicKey(publicKey: string): string | null {
  const raw = decodeDevicePublicKey(publicKey);
  return raw ? fingerprintMlDsa65PublicKey(raw) : null;
}

/** Export an MLDSA65-PUBLIC-KEY: prefixed string's raw 1952-byte public key
 *  as canonical base64url bytes. Throws on any decode failure or non-ML-DSA-65
 *  input — the runtime path that loads `DeviceIdentity` already enforces the
 *  MLDSA65-PUBLIC-KEY: prefix, so this is the strict post-validity helper.
 *  For untrusted / wire-format input, use `tryDecodeMlDsa65PublicKeyRaw` below
 *  which returns null on failure. */
export function publicKeyRawBase64UrlFromPem(publicKeyPem: string): string {
  if (!isMlDsa65PublicKey(publicKeyPem)) {
    throw new Error(
      "publicKeyRawBase64UrlFromPem: input is not an MLDSA65-PUBLIC-KEY: prefixed string; " +
        "this fork stores ML-DSA-65 only (no Ed25519 fallback).",
    );
  }
  const raw = decodeMlDsa65PublicKey(publicKeyPem);
  return Buffer.from(raw).toString("base64url");
}

/** Defensive variant of `publicKeyRawBase64UrlFromPem` that returns null on
 *  any decode failure. Use for untrusted / wire-format input where the
 *  caller wants to inspect / fail-closed without throwing. */
export function tryDecodeMlDsa65PublicKeyRaw(publicKeyPem: string): string | null {
  const raw = decodeDevicePublicKey(publicKeyPem);
  return raw ? Buffer.from(raw).toString("base64url") : null;
}

/** Verify a base64url ML-DSA-65 signature against stored or wire-format key material. */
export function verifyDeviceSignature(
  publicKey: string,
  payload: string,
  signatureBase64Url: string,
): boolean {
  const raw = decodeDevicePublicKey(publicKey);
  if (!raw) {
    return false;
  }
  return verifyMlDsa65SignatureRaw({
    publicKey: raw,
    payload,
    signatureBase64Url,
  });
}

/** Re-export the canonical ML-DSA-65 constants and prefix helpers so callers
 *  that previously imported them from this module keep working. */
export {
  MLDSA65_PUBLIC_KEY_LENGTH,
  MLDSA65_SECRET_KEY_LENGTH,
  isMlDsa65PublicKey,
  isMlDsa65SecretKey,
  encodeMlDsa65PublicKey,
  encodeMlDsa65SecretKey,
  decodeMlDsa65PublicKey,
  decodeMlDsa65SecretKey,
  fingerprintMlDsa65PublicKey,
  signMlDsa65Payload as signMlDsa65PayloadCanonical,
  verifyMlDsa65Signature as verifyMlDsa65SignatureCanonical,
} from "./mldsa65-key-storage.js";
