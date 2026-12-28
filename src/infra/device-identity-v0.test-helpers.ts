import fs from "node:fs";
import path from "node:path";
import { expect } from "vitest";
import type { DeviceIdentity } from "./device-identity.js";
import { requireNodeSqlite } from "./node-sqlite.js";

export function writeVersionZeroIdentity(
  file: string,
  expected: DeviceIdentity & { createdAtMs: number },
) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const { DatabaseSync } = requireNodeSqlite();
  const database = new DatabaseSync(file);
  try {
    expect(database.prepare("PRAGMA user_version").get()).toEqual({ user_version: 0 });
    database.exec(`
      CREATE TABLE device_identities (
        identity_key TEXT NOT NULL PRIMARY KEY,
        device_id TEXT NOT NULL,
        public_key_pem TEXT NOT NULL,
        private_key_pem TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX idx_device_identities_device
        ON device_identities(device_id, updated_at_ms DESC);
      `);
    database
      .prepare(`
        INSERT INTO device_identities (
          identity_key, device_id, public_key_pem, private_key_pem, created_at_ms, updated_at_ms
        ) VALUES (?, ?, ?, ?, ?, ?)
      `)
      .run(
        "primary",
        expected.deviceId,
        expected.publicKeyPem,
        expected.privateKeyPem,
        expected.createdAtMs,
        expected.createdAtMs,
      );
  } finally {
    database.close();
  }
}
