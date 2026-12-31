import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { pathToFileURL } from "node:url";

const product = (file) => import(pathToFileURL(resolve(file)));
const { deriveDeviceIdFromPublicKey, verifyDeviceSignature } = await product(
  "src/infra/device-identity.ts",
);
const { buildDeviceAuthPayload, buildDeviceAuthPayloadV3 } = await product(
  "src/gateway/device-auth.ts",
);
assert.equal(process.platform, "darwin");
assert.equal(process.arch, process.env.RUNNER_ARCH === "X64" ? "x64" : "arm64");
console.log("NODE_ARCH=" + process.arch);
assert.equal(process.env.RUNNER_ENVIRONMENT, "github-hosted");
const udid = process.env.SIM_ID;
assert.match(udid, /^[A-Fa-f0-9-]{36}$/);
const bundle = "org.openclawtest.IdentityProof";
function sim(action, args, nonce) {
  console.log("IOS_SIMCTL_START=" + action);
  return execFileSync("xcrun", ["simctl", action, udid, ...args], {
    encoding: "utf8",
    timeout: 240000,
    env: nonce ? { ...process.env, SIMCTL_CHILD_PQC_TEST_NONCE: nonce } : process.env,
  }).trim();
}
sim("install", [process.argv[2]]);
const container = sim("get_app_container", [bundle, "data"]);
assert.ok(container.startsWith("/"));
const db = join(
  container,
  "Library",
  "Application Support",
  "IdentityProof",
  "state",
  "openclaw.sqlite",
);
assert.equal(existsSync(db), false);
async function verifyLaunch() {
  const nonce = randomUUID();
  const output = join(container, "Documents", nonce + ".json");
  assert.equal(existsSync(output), false);
  const launched = sim("launch", [bundle], nonce);
  const pid = launched.match(/:\s*(\d+)$/)?.[1];
  assert.ok(pid);
  console.log("IOS_SIMULATOR_LAUNCH=PASS");
  try {
    for (let n = 0; n < 480 && !existsSync(output); n++) await delay(250);
    assert.ok(existsSync(output), "No response from the iOS identity application");
    const raw = readFileSync(output, "utf8");
    assert.ok(raw !== "failed", "iOS persistence or signing failed");
    const wire = JSON.parse(raw);
    assert.equal(wire.length, 2);
    assert.ok(statSync(db).size > 0);
    const [v2, v3] = wire;
    const args = {
      deviceId: v2.id,
      clientId: "openclaw-ios",
      clientMode: "node",
      role: "node",
      scopes: [],
      signedAtMs: 1800000000000,
      token: "synthetic-test-token",
      nonce,
    };
    for (const [packet, payload] of [
      [v2, buildDeviceAuthPayload(args)],
      [v3, buildDeviceAuthPayloadV3({ ...args, platform: "iOS", deviceFamily: "iPhone" })],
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
    return { pid, id: v2.id, key: v2.publicKey };
  } finally {
    sim("terminate", [bundle]);
  }
}
try {
  const first = await verifyLaunch();
  console.log("IOS_FIRST_IDENTITY_AND_V2_V3=PASS");
  const second = await verifyLaunch();
  assert.notEqual(first.pid, second.pid);
  assert.equal(first.id, second.id);
  assert.ok(first.key === second.key);
  console.log("IOS_RELAUNCH_SQLITE_IDENTITY=PASS");
  console.log("IOS_NODE_V2_V3_AND_MODIFIED_PAYLOAD_REJECTION=PASS");
} finally {
  sim("uninstall", [bundle]);
}
