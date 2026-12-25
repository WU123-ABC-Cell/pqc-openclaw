// Only relative timings leave the runner. Count requests at the loopback bridge,
// not application status changes or TCP connections.
import assert from "node:assert/strict";
import { writeSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";

export function retryWindow() {
  const samples = { node: [], operator: [] };
  const duration = 40000;
  let identity;
  let started;
  return {
    observe(device, wrong) {
      identity ??= device;
      assert(
        device.id === identity.id && device.publicKey === identity.publicKey,
        "identity-change",
      );
      if (!wrong) {
        return;
      }
      const now = performance.now();
      started ??= now;
      const elapsed = now - started;
      if (elapsed < duration) {
        samples[device.role].push({ ms: Math.round(elapsed), rejected: false });
        return samples[device.role].at(-1);
      }
    },
    async finish() {
      assert(identity && started !== undefined, "no-retry-baseline");
      await delay(Math.max(0, Math.ceil(duration - (performance.now() - started))));
      for (const [role, rows] of Object.entries(samples)) {
        assert(rows.length > 0, "missing-role");
        const prefix = "IOS_RETRY_" + role.toUpperCase();
        writeSync(3, prefix + "_TIMES_MS=" + rows.map((v) => v.ms).join(",") + "\n");
        for (let i = 0; i < 100 && rows.some((item) => !item.rejected); i++) {
          await delay(50);
        }
        assert(
          rows.every((item) => item.rejected),
          "unconfirmed-rejection",
        );
        writeSync(3, prefix + "_REJECTIONS=" + rows.length + "\n");
      }
      writeSync(3, "IOS_RETRY_WINDOW_MS=" + duration + "\n");
    },
  };
}
