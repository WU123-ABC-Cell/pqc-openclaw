import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, writeSync } from "node:fs";
import { join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { withGateway } from "./gateway-session.mjs";

const exec = promisify(execFile);
const udid = process.env.SIM_ID;
const app = resolve(process.argv[2]);
const bundle = process.argv[3];
const scenario = process.argv[4] ?? "none";
assert(["correct", "wrong", "none"].includes(scenario));
const prefix = scenario === "none" ? "IOS_E2E_" : "IOS_TOKEN_" + scenario.toUpperCase() + "_";
const mark = (name) => writeSync(3, prefix + name + "=PASS\n");
let stage = "preflight";
async function sim(action, args, env = process.env) {
  const { stdout } = await exec("xcrun", ["simctl", action, udid, ...args], {
    env,
    timeout: 180000,
  });
  return stdout.trim();
}

function checkDatabase(path, proof) {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    // Only the public columns leave the application's identity database.
    const rows = db
      .prepare("SELECT device_id, public_key_pem FROM device_identities WHERE device_id=?")
      .all(proof.id);
    assert(rows.length === 1 && rows[0].device_id === proof.id);
    const pem =
      "MLDSA65-PUBLIC-KEY:" + Buffer.from(proof.publicKey, "base64url").toString("base64");
    assert(rows[0].public_key_pem === pem);
  } finally {
    db.close();
  }
}

async function seedCredential(port, instance, token) {
  stage = "seed-install";
  const seed = resolve(process.argv[5]);
  assert(seed.endsWith("/CredentialSeed.app") && /^[0-9a-f]{64}$/.test(token));
  await sim("install", [seed]);
  const data = await sim("get_app_container", [bundle, "data"]);
  assert(data.startsWith("/"));
  const input = join(data, "Documents", "seed.json");
  const ready = join(data, "Documents", "seed.ready");
  assert(!existsSync(ready));
  writeFileSync(input, JSON.stringify({ instance, port, token }), { mode: 0o600, flag: "wx" });
  stage = "seed-keychain";
  await sim("launch", [bundle]);
  for (let i = 0; i < 240 && !existsSync(ready); i++) {
    await delay(250);
  }
  assert(!existsSync(input) && readFileSync(ready, "utf8") === "ready", "seed-not-ready");
  await sim("terminate", [bundle]);
  mark("KEYCHAIN_READY");
}

async function launch(port, waitForProof, token) {
  const instance = randomUUID().toUpperCase();
  if (token) {
    await seedCredential(port, instance, token);
  }
  stage = "install";
  await sim("install", [app]);
  try {
    stage = "check-install";
    const installed = await sim("get_app_container", [bundle, "app"]);
    assert(installed.endsWith("/OpenClaw.app"));
    const { stdout } = await exec("plutil", [
      "-extract",
      "OpenClawGitCommit",
      "raw",
      join(installed, "Info.plist"),
    ]);
    assert(stdout.trim() === process.env.PRODUCT_SHA);
    mark("INSTALLED_APP_SHA");
    const data = await sim("get_app_container", [bundle, "data"]);
    assert(data.startsWith("/"));
    const state = join(data, "Library", "Application Support", "Acceptance-" + randomUUID());
    const log = join(data, "Library", "Caches", "openclaw-gateway.log");
    assert(!existsSync(state) && !existsSync(log));
    stage = "launch";
    // Only launch the installed product. No token is supplied via arguments or environment.
    const start = async () => {
      const result = await sim(
        "launch",
        [
          bundle,
          "-gateway.autoconnect",
          "YES",
          "-gateway.manual.enabled",
          "YES",
          "-gateway.manual.host",
          "127.0.0.1",
          "-gateway.manual.port",
          String(port),
          "-gateway.manual.tls",
          "NO",
          "-node.instanceId",
          instance,
        ],
        { ...process.env, SIMCTL_CHILD_OPENCLAW_STATE_DIR: state },
      );
      assert(result.startsWith(bundle + ":") && /:\s*[1-9]\d*$/.test(result));
      mark("OPENCLAW_APP_LAUNCH");
    };
    await start();
    stage = "handshake";
    const timeout = AbortSignal.timeout(240000);
    const logText = () => (existsSync(log) ? readFileSync(log, "utf8") : "");
    const attempt = "url=ws://127.0.0.1:" + port;
    const connected = "] gateway connected host=127.0.0.1 scheme=ws";
    const proof = await Promise.race([
      waitForProof(async () => {
        await sim("terminate", [bundle]);
        await start();
        mark("RELAUNCHED_AFTER_APPROVAL");
      }),
      new Promise((_, reject) => {
        timeout.addEventListener("abort", () => reject(new Error("handshake-timeout")), {
          once: true,
        });
      }),
    ]).catch((error) => {
      const text = logText();
      if (text.includes(attempt)) {
        mark("CLIENT_ATTEMPT");
      }
      if (text.includes(connected)) {
        mark("CLIENT_CONNECTED_LOG");
      }
      throw error;
    });
    stage = "app-confirmation";
    const confirmation = proof.rejected ? "] gateway connect error:" : connected;
    for (let n = 0; n < 240 && !logText().includes(confirmation); n++) {
      await delay(250);
    }
    const text = logText();
    assert(
      text.includes(attempt) && text.indexOf(confirmation) > text.indexOf(attempt),
      "client-log",
    );
    if (proof.rejected) {
      assert(!text.includes(connected), "unexpected-connection");
      mark("CLIENT_ERROR_LOG");
    } else {
      mark("CLIENT_CONNECTED_LOG");
    }
    stage = "sqlite";
    checkDatabase(join(state, "state", "openclaw.sqlite"), proof);
    mark("APP_SQLITE_MATCH");
  } finally {
    await sim("terminate", [bundle]).catch(() => {});
    await sim("uninstall", [bundle]);
    mark("APP_UNINSTALLED");
  }
}

try {
  assert(process.platform === "darwin" && process.env.RUNNER_ENVIRONMENT === "github-hosted");
  assert(/^[0-9A-F-]{36}$/.test(udid) && /^[\w.-]+$/.test(bundle));
  assert(app.endsWith("/OpenClaw.app") && /^[0-9a-f]{40}$/.test(process.env.PRODUCT_SHA));
  stage = "start-gateway";
  await withGateway(launch, mark, scenario);
  mark("REAL_CLIENT_GATEWAY");
  process.exit(0);
} catch (error) {
  const reason = String(error.message);
  const code = /^[a-zA-Z0-9_-]{1,64}$/.test(reason) ? reason : "failed";
  writeSync(3, prefix + "FAILURE=" + stage + "/" + code + "\n");
  process.exit(1);
}
