// Doctor archives a verified legacy primary separately from all signable identities.
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import type { Selectable } from "kysely";
import {
  deserializeWrappedSecret,
  serializeWrappedSecret,
  unwrapSecret,
  wrapSecret,
  type WrappingKeyProvider,
} from "../security/secret-wrapping.js";
import { ensureRetiredDeviceIdentitiesSchema } from "../state/openclaw-state-db-schema-additive.js";
import type { DB } from "../state/openclaw-state-db.generated.js";
import { normalizeLegacyDeviceIdentity } from "./device-identity-legacy.js";
import { DeviceIdentityStorageError } from "./device-identity-store.crypto.js";
import { executeSqliteQuerySync, getNodeSqliteKysely } from "./kysely-sync.js";

type Row = Selectable<DB["device_identities"]>;
type Receipt = Selectable<DB["retired_device_identities"]>;

export function verifiedLegacyPrimary(row: Row | undefined) {
  if (
    !row ||
    row.identity_key !== "primary" ||
    ![row.created_at_ms, row.updated_at_ms].every((ms) => Number.isSafeInteger(ms) && ms >= 0)
  ) {
    return undefined;
  }
  const source = {
    identity_key: row.identity_key,
    device_id: row.device_id,
    public_key_pem: row.public_key_pem,
    private_key_pem: row.private_key_pem,
    created_at_ms: row.created_at_ms,
    updated_at_ms: row.updated_at_ms,
  };
  // Accept only the exact Swift v0 layout or its additive upgrade with no PQC material.
  if (
    !isDeepStrictEqual({ ...row }, source) &&
    !isDeepStrictEqual(
      { ...row },
      {
        ...source,
        mldsa_public_key_pem: null,
        mldsa_private_key_pem: null,
        mldsa_private_key_wrapped: null,
        mldsa_private_key_wrap_key_id: null,
      },
    )
  ) {
    return undefined;
  }
  const identity = normalizeLegacyDeviceIdentity({
    version: 1,
    deviceId: row.device_id,
    publicKeyPem: row.public_key_pem,
    privateKeyPem: row.private_key_pem,
    createdAtMs: row.created_at_ms,
  });
  if (
    identity &&
    identity.deviceId === row.device_id &&
    identity.publicKeyPem.trim() === row.public_key_pem.trim() &&
    identity.privateKeyPem.trim() === row.private_key_pem.trim()
  ) {
    return source;
  }
  return undefined;
}

function archiveContext(entry: Omit<Receipt, "wrapped_identity">) {
  return Buffer.from(
    JSON.stringify([
      "retired_device_identities",
      "primary",
      "Ed25519",
      entry.legacy_device_id,
      entry.replacement_device_id,
      entry.retired_at_ms,
      entry.wrapping_key_id,
    ]),
  );
}

export function readArchivedPrimary(entry: Receipt, provider: WrappingKeyProvider) {
  const wrapped = deserializeWrappedSecret(entry.wrapped_identity);
  if (entry.wrapping_key_id !== wrapped.keyId) {
    throw new DeviceIdentityStorageError("Unexpected archive key.");
  }
  const bytes = unwrapSecret(wrapped, provider, archiveContext(entry));
  try {
    const source = verifiedLegacyPrimary(JSON.parse(bytes.toString("utf8")));
    if (!source || source.device_id !== entry.legacy_device_id) {
      throw new DeviceIdentityStorageError("Unexpected archived identity.");
    }
    return source;
  } finally {
    bytes.fill(0);
  }
}

export function planRetirement(
  row: Row | undefined,
  confirmedId: string,
  replacement: Row,
  provider: WrappingKeyProvider,
): Receipt {
  const source = verifiedLegacyPrimary(row);
  if (!source || source.device_id !== confirmedId || confirmedId === replacement.device_id) {
    throw new DeviceIdentityStorageError("Legacy primary could not be confirmed.");
  }
  const metadata = {
    legacy_device_id: confirmedId,
    replacement_device_id: replacement.device_id,
    retired_at_ms: replacement.created_at_ms,
    wrapping_key_id: provider.getActiveKey().keyId,
  };
  const plaintext = Buffer.from(JSON.stringify(source));
  try {
    const entry = {
      ...metadata,
      wrapped_identity: serializeWrappedSecret(
        wrapSecret(plaintext, provider, archiveContext(metadata)),
      ),
    };
    if (!isDeepStrictEqual(readArchivedPrimary(entry, provider), source)) {
      throw new DeviceIdentityStorageError("Legacy identity archive failed verification.");
    }
    return entry;
  } finally {
    plaintext.fill(0);
  }
}

export function insertRetirement(db: DatabaseSync, entry: Receipt) {
  ensureRetiredDeviceIdentitiesSchema(db);
  const sql = getNodeSqliteKysely<DB>(db);
  executeSqliteQuerySync(db, sql.insertInto("retired_device_identities").values(entry));
}

export function verifyRetirement(db: DatabaseSync, entry: Receipt) {
  const sql = getNodeSqliteKysely<DB>(db);
  const saved = executeSqliteQuerySync(
    db,
    sql
      .selectFrom("retired_device_identities")
      .selectAll()
      .where("legacy_device_id", "=", entry.legacy_device_id),
  ).rows[0];
  if (!isDeepStrictEqual({ ...saved }, entry)) {
    throw new DeviceIdentityStorageError("The legacy identity archive was not retained.");
  }
  for (const table of [
    "device_auth_tokens",
    "device_pairing_pending",
    "device_pairing_paired",
    "device_bootstrap_tokens",
  ] as const) {
    if (
      executeSqliteQuerySync(
        db,
        sql
          .selectFrom(table)
          .select("device_id")
          .where("device_id", "=", entry.replacement_device_id)
          .limit(1),
      ).rows.length
    ) {
      throw new DeviceIdentityStorageError(
        "Replacement identity has existing credentials or pairing state.",
      );
    }
  }
}
