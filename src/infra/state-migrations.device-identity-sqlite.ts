// Explicit Doctor-only retirement. Ordinary repair must never opt into this operation.
import { resolveStateDir } from "../config/paths.js";
import { withExistingOpenClawStateDatabaseReadOnly } from "../state/openclaw-state-db-readonly.js";
import { tableExists } from "../state/openclaw-state-db-schema-helpers.js";
import type { DB } from "../state/openclaw-state-db.generated.js";
import { openOpenClawStateDatabase } from "../state/openclaw-state-db.js";
import { acquireDeviceIdentityCoordinator } from "./device-identity-coordinator.js";
import {
  resolveDeviceIdentityStore,
  upgradeDeviceIdentityPopulationWrapped,
} from "./device-identity-store.js";
import { readArchivedPrimary, verifiedLegacyPrimary } from "./device-identity-store.retirement.js";
import { resolveDeviceIdentityWrappingOptions } from "./device-identity.js";
import { executeSqliteQueryTakeFirstSync, getNodeSqliteKysely } from "./kysely-sync.js";
import {
  detectLegacyDeviceIdentity,
  hasLegacyDeviceIdentityPath,
} from "./state-migrations.device-identity-repair.js";
import { withLegacyMigrationStateLock } from "./state-migrations.lock.js";
import type { MigrationMessages } from "./state-migrations.types.js";

function refused(reason: string): MigrationMessages {
  return { changes: [], warnings: [reason] };
}

function inspectPrimary(env: NodeJS.ProcessEnv) {
  return withExistingOpenClawStateDatabaseReadOnly(
    ({ db }) => {
      const sql = getNodeSqliteKysely<DB>(db);
      const row = executeSqliteQueryTakeFirstSync(
        db,
        sql.selectFrom("device_identities").selectAll().where("identity_key", "=", "primary"),
      );
      if (!row) {
        return undefined;
      }
      const legacy = verifiedLegacyPrimary(row);
      if (legacy) {
        return { legacy: legacy.device_id };
      }
      if (tableExists(db, "retired_device_identities")) {
        const archive = executeSqliteQueryTakeFirstSync(
          db,
          sql
            .selectFrom("retired_device_identities")
            .selectAll()
            .where("replacement_device_id", "=", row.device_id),
        );
        if (archive) {
          return { archive };
        }
      }
      return undefined;
    },
    { env },
  );
}

const pairing =
  "No approvals or tokens were transferred. Review and revoke old access separately on each gateway. Reconnect and verify the new device ID, roles and scopes before approving its own request with openclaw devices approve <requestId>.";

export async function retireLegacySqliteDevice(
  mode: string,
  env: NodeJS.ProcessEnv = process.env,
): Promise<MigrationMessages> {
  const stateDir = resolveStateDir(env);
  const conflict = () => hasLegacyDeviceIdentityPath(detectLegacyDeviceIdentity({ stateDir }));
  try {
    const snapshot = inspectPrimary(env);
    if (mode === "inspect" && snapshot?.archive) {
      const provider = resolveDeviceIdentityWrappingOptions({ env }, false).wrappingKeyProvider;
      if (!provider) {
        return refused("Restore the original wrapping key to verify the retirement archive.");
      }
      const source = readArchivedPrimary(snapshot.archive, provider);
      return {
        changes: [
          `Verified encrypted archive for ${source.device_id}. Replacement ID: ${snapshot.archive.replacement_device_id}.`,
          pairing,
        ],
        warnings: [],
      };
    }
    if (!snapshot?.legacy || conflict()) {
      return refused(
        "No eligible SQLite Ed25519 primary or a conflicting file claim exists. Check identity state before retrying.",
      );
    }
    if (mode === "inspect") {
      return {
        changes: [
          `Legacy SQLite Ed25519 primary: ${snapshot.legacy}. No changes made.`,
          "Stop the gateway. Back up state and keep its wrapping key separately. Retirement archives the old key and generates a new ML-DSA-65 identity requiring fresh pairing. It does not revoke remote access.",
          `To confirm run openclaw doctor --retire-legacy-device ${snapshot.legacy}`,
        ],
        warnings: [],
      };
    }
    if (snapshot.legacy !== mode) {
      return refused("Device ID does not match the current legacy primary. Inspect again.");
    }
    return await withLegacyMigrationStateLock({
      stateDir,
      env,
      label: "SQLite device identity",
      releaseLabel: "SQLite device identity",
      retryGuidance: "Stop the gateway and inspect again.",
      run: async (lockedEnv) => {
        const options = { env: lockedEnv };
        const owner = acquireDeviceIdentityCoordinator({
          databasePath: resolveDeviceIdentityStore(options).databasePath,
          env: lockedEnv,
        });
        try {
          if (conflict() || inspectPrimary(lockedEnv)?.legacy !== mode) {
            return refused("Legacy identity changed. Inspect again.");
          }
          // Let the schema owner add the nullable wrapping columns to Swift v0 before planning.
          openOpenClawStateDatabase(options);
          const wrapped = resolveDeviceIdentityWrappingOptions(options, true);
          const result = upgradeDeviceIdentityPopulationWrapped(wrapped, {
            retireLegacyPrimaryId: mode,
          });
          if (!result.upgraded.includes("primary")) {
            return refused(
              "Another identity blocked retirement. Check the wrapping keys and backups.",
            );
          }
          const saved = inspectPrimary(lockedEnv)?.archive;
          if (!saved || saved.legacy_device_id !== mode) {
            return refused("Retirement committed but readback failed. Inspect before proceeding.");
          }
          return {
            changes: [
              `Archived ${mode}. New ML-DSA-65 device ID: ${saved.replacement_device_id}. Keep the archive wrapping key separately.`,
              pairing,
            ],
            warnings: [],
          };
        } finally {
          owner.release();
        }
      },
    });
  } catch {
    return refused(
      "Could not verify SQLite device retirement. Check locks, state and the original wrapping key. Run openclaw doctor --retire-legacy-device inspect before retrying.",
    );
  }
}
