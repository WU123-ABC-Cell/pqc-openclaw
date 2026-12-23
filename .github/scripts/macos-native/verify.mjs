import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtempSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

// Load both validators from the pinned product checkout, not from the harness.
const product = (file) => import(pathToFileURL(resolve(file)));
const { deriveDeviceIdFromPublicKey, verifyDeviceSignature } = await product(
  "src/infra/device-identity.ts",
);
const { buildDeviceAuthPayload, buildDeviceAuthPayloadV3 } = await product(
  "src/gateway/device-auth.ts",
);

assert.equal(process.platform, "darwin");
assert.equal(process.env.RUNNER_ENVIRONMENT, "github-hosted");
const state = mkdtempSync(join(process.env.RUNNER_TEMP, "pqc-apple-"));
const database = join(state, "state", "openclaw.sqlite");
const probe = process.argv[2];
function readAndVerify() {
  const nonce = randomUUID();
  const wire = JSON.parse(
    execFileSync(probe, [nonce], {
      env: {
        HOME: state,
        OPENCLAW_STATE_DIR: state,
        TMPDIR: process.env.RUNNER_TEMP,
        PATH: process.env.PATH,
      },
      timeout: 60000,
      encoding: "utf8",
    }),
  );
  assert.equal(wire.length, 2);
  assert.ok(statSync(database).size > 0);
  const [v2, v3] = wire;
  const args = {
    deviceId: v2.id,
    clientId: "openclaw-macos",
    clientMode: "ui",
    role: "operator",
    scopes: ["operator.read"],
    signedAtMs: 1800000000000,
    token: "synthetic-test-token",
    nonce,
  };
  for (const [packet, payload] of [
    [v2, buildDeviceAuthPayload(args)],
    [v3, buildDeviceAuthPayloadV3({ ...args, platform: "macOS", deviceFamily: "Mac" })],
  ]) {
    assert.equal(packet.nonce, nonce);
    assert.equal(packet.signedAt, args.signedAtMs);
    assert.match(packet.id, /^[a-f0-9]{64}$/);
    assert.equal(packet.id, v2.id);
    assert.ok(packet.publicKey === v2.publicKey);
    assert.equal(Buffer.from(packet.publicKey, "base64url").length, 1952);
    assert.equal(Buffer.from(packet.signature, "base64url").length, 3309);
    assert.equal(deriveDeviceIdFromPublicKey(packet.publicKey), packet.id);
    assert.equal(verifyDeviceSignature(packet.publicKey, payload, packet.signature), true);
    assert.equal(verifyDeviceSignature(packet.publicKey, payload + "!", packet.signature), false);
  }
  return v2;
}
const first = readAndVerify();
console.log("SWIFT_SIGN_NODE_VERIFY_V2_V3=PASS");
const second = readAndVerify();
assert.notEqual(first.nonce, second.nonce);
assert.equal(first.id, second.id);
assert.ok(first.publicKey === second.publicKey);
console.log("SWIFT_SQLITE_RELOAD_SECOND_PROCESS=PASS");
console.log("SWIFT_SIGN_NODE_REJECT_MODIFIED_PAYLOAD=PASS");
