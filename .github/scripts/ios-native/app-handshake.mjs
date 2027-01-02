import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, readFileSync, statSync, writeFileSync, writeSync } from "node:fs";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { DatabaseSync } from "node:sqlite";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { withGateway } from "./gateway-session.mjs";
import {
  afterReconnect,
  classifyUIFailure,
  singleSettingsDispatch,
  expiryDispatch,
  expiryTap,
  settingsEvent,
} from "./ui-diagnostics.mjs";

const exec = promisify(execFile);
const udid = process.env.SIM_ID;
const app = resolve(process.argv[2]);
const bundle = process.argv[3];
const scenario = process.argv[4] ?? "none";
const recovery = scenario === "recovery";
assert(["correct", "wrong", "none", "recovery"].includes(scenario));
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
    const { stdout: revision } = await exec("plutil", [
      "-extract",
      "OpenClawGitCommit",
      "raw",
      join(installed, "Info.plist"),
    ]);
    assert(revision.trim() === process.env.PRODUCT_SHA);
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
      return result.slice(result.lastIndexOf(":") + 1).trim();
    };
    let activePID = await start();
    const processIdentity = async () => {
      const { stdout } = await exec("/bin/ps", [
        "-ww",
        "-p",
        activePID,
        "-o",
        "lstart=",
        "-o",
        "comm=",
      ]);
      assert(stdout.trim().endsWith("OpenClaw"), "app-process");
      return stdout.trim();
    };
    const initialProcess = recovery ? await processIdentity() : undefined;
    let activeProcess = initialProcess;
    const verifyLiveCorrection = async () => {
      assert((await processIdentity()) === activeProcess, "unexpected-process-change");
      mark(
        activeProcess === initialProcess
          ? "CORRECTED_IN_ORIGINAL_PROCESS"
          : "CONFIRMED_IN_RETRY_PROCESS",
      );
    };
    stage = "handshake";
    const timeout = AbortSignal.timeout(recovery ? 2100000 : 240000);
    const logText = () => (existsSync(log) ? readFileSync(log, "utf8") : "");
    const attempt = "url=ws://127.0.0.1:" + port;
    const connected = "] gateway connected host=127.0.0.1 scheme=ws";
    const database = join(state, "state", "openclaw.sqlite");
    const inode = (path) => statSync(path, { bigint: true }).ino;
    const binary = join(installed, "OpenClaw");
    const appInode = inode(binary);
    let dbInode;
    let confirmation;
    const uiFailure = Promise.withResolvers();
    const correct = async (previous, beginCorrection) => {
      stage = "rejection-check";
      const before = logText();
      assert(
        before.includes(attempt) &&
          before.includes("] gateway connect error:") &&
          !before.includes(connected),
        "rejection-log",
      );
      checkDatabase(database, previous);
      dbInode = inode(database);
      mark("REJECTED_SQLITE_MATCH");
      // Keep the rejected app running. Any further stale credential now fails
      // the gateway check instead of being hidden by a controller restart.
      assert((await processIdentity()) === initialProcess, "retry-restarted-app");
      mark("REJECTION_PROCESS_STILL_RUNNING");
      const shared = beginCorrection();
      assert(shared !== token && /^[0-9a-f]{64}$/.test(shared));
      stage = "stage-link";
      await sim("openurl", [
        "openclaw-debug://gateway?host=127.0.0.1&port=" + port + "&tls=0&token=" + shared,
      ]);
      mark("SETUP_LINK_DELIVERED");
      stage = "await-corrected-session";
      // Let the gateway handle a signed request while the UI runner is
      // collecting results. A failed UI test still fails this acceptance.
      confirmation = runUI("testConfirmStagedLink").catch((error) => {
        const reason = /^[a-z0-9-]{1,64}$/.test(error.message) ? error.message : "driver";
        writeSync(3, prefix + "UI_FAILURE=" + reason + "\n");
        const timer = setTimeout(() => uiFailure.reject(error), 30000);
        timer.unref();
        return error;
      });
    };
    async function retryLaunch(original, begin) {
      stage = "explicit-relaunch";
      assert(confirmation, "ui-not-started");
      const error = await confirmation;
      if (error) {
        throw error;
      }
      await verifyLiveCorrection();
      checkDatabase(database, original);
      assert(inode(database) === dbInode && inode(binary) === appInode, "retry-install");
      mark("BEFORE_RETRY_SAME_INSTALL");
      await sim("terminate", [bundle]);
      begin();
      activePID = await start();
      activeProcess = await processIdentity();
      assert(activeProcess !== initialProcess, "failed-to-relaunch");
      mark("EXPLICIT_RELAUNCH_COMPLETE");
      stage = "after-relaunch";
    }
    let manualTap;
    const reportReconnect = () => {
      const labels = afterReconnect(logText(), manualTap, port);
      for (const label of labels) {
        mark("POST_TAP_" + label);
      }
      return labels;
    };
    // Observe the existing synchronous OS logger separately from its async file sink.
    // Diagnostic only: never accept a missing file or failed gateway proof on this basis.
    let observer;
    const observed = [];
    function observeSettings() {
      observer = spawn(
        "xcrun",
        [
          "simctl",
          "spawn",
          udid,
          "log",
          "stream",
          "--style",
          "ndjson",
          "--level",
          "info",
          "--predicate",
          'process == "OpenClaw" AND category == "GatewayDiag" AND eventMessage CONTAINS "settings reconnect "',
        ],
        { stdio: ["ignore", "pipe", "ignore"] },
      );
      observer.on("error", () => {});
      const lines = createInterface({ input: observer.stdout });
      lines.on("line", (line) => {
        const msg = settingsEvent(line, Number(activePID));
        if (msg && observed.length < 64) {
          observed.push(msg);
        }
      });
    }
    function verifyExpiryDispatch() {
      const dispatch = expiryDispatch(afterReconnect(logText(), manualTap, port));
      mark("SETTINGS_" + dispatch);
      assert(dispatch === "ACKNOWLEDGED", "settings-dispatch");
      mark("TAPPED_RECONNECT");
    }
    async function manualResume(original, begin) {
      stage = "manual-resume";
      assert(confirmation, "ui-not-started");
      const error = await confirmation;
      if (error) {
        throw error;
      }
      await verifyLiveCorrection();
      checkDatabase(database, original);
      assert(inode(database) === dbInode && inode(binary) === appInode, "manual-install");
      begin();
      mark("MANUAL_UI_STARTED");
      const expiry = process.env.APPROVAL_CASE === "expiry";
      const mode = process.env.TOUCH_MODE;
      if (expiry) {
        assert(mode === "tap" || mode === "press", "invalid-touch-mode");
        observeSettings();
      }
      const test = mode === "tap" ? "testQuickTapAfterExpiry" : "testShortPressAfterExpiry";
      const tap = await runUI(expiry ? test : "testReconnectAfterApproval");
      manualTap = tap;
      await verifyLiveCorrection();
      mark("MANUAL_UI_TAP");
      return tap;
    }
    async function runUI(testName) {
      const started = Date.now();
      let tap;
      const resultBundle = resolve(process.env.OPENCLAW_HOME, testName + ".xcresult");
      try {
        const run = exec(
          "xcodebuild",
          [
            "-project",
            resolve(process.argv[6], "Recovery.xcodeproj"),
            "-scheme",
            "RecoveryUITests",
            "-configuration",
            "Debug",
            "-destination",
            "platform=iOS Simulator,id=" + udid,
            "-derivedDataPath",
            resolve(process.argv[7]),
            "-resultBundlePath",
            resultBundle,
            "-parallel-testing-enabled",
            "NO",
            "-only-testing:RecoveryUITests/RecoveryUITests/" + testName,
            "test-without-building",
          ],
          {
            timeout: 1200000,
            maxBuffer: 16 * 1024 * 1024,
            env: { ...process.env, NSUnbufferedIO: "YES" },
          },
        );
        const reported = new Set();
        for (const stream of [run.child.stdout, run.child.stderr]) {
          stream.on("data", (chunk) => {
            const text = chunk.toString();
            for (const [tag, marker] of [
              ["Testing started", "XCTEST_STARTED"],
              ["Test Suite", "XCTEST_SUITE"],
              [testName + "]' passed", "XCTEST_CASE_PASSED"],
            ]) {
              if (text.includes(tag) && !reported.has(marker)) {
                reported.add(marker);
                mark(marker);
              }
            }
          });
        }
        const { stdout, stderr } = await run;
        const output = stdout + stderr;
        if (testName === "testQuickTapAfterExpiry" || testName === "testShortPressAfterExpiry") {
          const finished = Date.now();
          const runner = await sim("get_app_container", [
            "org.openclawtest.RecoveryUITests.xctrunner",
            "data",
          ]);
          const receipt = expiryTap(
            readFileSync(join(runner, "Documents", "approval-tap.txt"), "utf8"),
            started,
            finished,
            process.env.TOUCH_MODE,
          );
          tap = receipt.stamp;
          writeSync(3, "IOS_DRIVER_GESTURE=" + receipt.gesture + "\n");
          writeSync(3, "IOS_DRIVER_ROW=" + receipt.row + "\n");
          mark("DRIVER_TAP_ISSUED");
          writeSync(3, "IOS_MANUAL_TAP_MS=" + tap + "\n");
        } else if (testName === "testReconnectAfterApproval") {
          const pattern = /IOS_MANUAL_(RESUME|RECONNECT|RETRY)_MS_(\d{13})/;
          let match = output.match(pattern);
          if (!match) {
            const runner = await sim("get_app_container", [
              "org.openclawtest.RecoveryUITests.xctrunner",
              "data",
            ]);
            match = readFileSync(join(runner, "Documents", "approval-tap.txt"), "utf8").match(
              pattern,
            );
          }
          assert(match, "missing-manual-tap");
          tap = Number(match[2]);
          mark("TAPPED_" + match[1]);
          writeSync(3, "IOS_MANUAL_TAP_MS=" + tap + "\n");
        }
        mark("XCODEBUILD_EXIT_ZERO");
        if ((stdout + stderr).includes("** TEST EXECUTE SUCCEEDED **")) {
          mark("XCODE_TEST_EXECUTE_BANNER");
        }
      } catch (error) {
        const output = String(error.stdout) + String(error.stderr);
        let failureSummary;
        try {
          const result = await exec(
            "xcrun",
            ["xcresulttool", "get", "test-results", "summary", "--path", resultBundle],
            { timeout: 30000 },
          );
          failureSummary = JSON.parse(result.stdout);
        } catch {
          // A launch failure may not produce a result bundle. Preserve the original failure.
        }
        const { reason, execution } = classifyUIFailure(output, failureSummary);
        writeSync(3, prefix + "UI_EXECUTION=" + execution + "\n");
        writeSync(3, prefix + "UI_DIAGNOSIS=" + reason + "\n");
        const code = error.killed
          ? "timeout"
          : Number.isInteger(error.code)
            ? String(error.code)
            : "unknown";
        throw new Error("xcodebuild-exit-" + code, { cause: error });
      }
      // test-without-building can print a different banner than test.
      // Require one executed, passing test in this invocation's own result.
      mark("UI_RESULT_READY");
      const { stdout: json } = await exec(
        "xcrun",
        ["xcresulttool", "get", "test-results", "summary", "--path", resultBundle],
        { timeout: 90000 },
      );
      const summary = JSON.parse(json);
      assert(
        summary.passedTests === 1 &&
          summary.failedTests === 0 &&
          summary.skippedTests === 0 &&
          summary.totalTestCount === 1,
        "ui-result-counts",
      );
      mark("ONE_UI_TEST_PASSED");
      mark(testName === "testConfirmStagedLink" ? "CONFIRM_LINK_UI_TEST" : "RECONNECT_UI_TEST");
      return tap;
    }
    const proof = await Promise.race([
      uiFailure.promise,
      waitForProof(
        async (beginRelaunch, original) => {
          if (recovery) {
            stage = "live-confirmation";
            await verifyLiveCorrection();
            checkDatabase(database, original);
            assert(inode(database) === dbInode && inode(binary) === appInode, "live-install");
            for (let n = 0; n < 240 && !logText().includes(connected); n++) {
              await delay(250);
            }
            assert(logText().includes(connected), "live-client-log");
            if (manualTap) {
              const labels = reportReconnect();
              if (process.env.APPROVAL_CASE === "expiry") {
                assert(singleSettingsDispatch(labels), "settings-dispatch");
              }
              assert(labels.includes("NODE_ATTEMPT"), "no-post-tap-attempt");
            }
            mark("LIVE_CLIENT_AND_DATABASE");
            assert(confirmation, "ui-not-started");
            const error = await confirmation;
            if (error) {
              throw error;
            }
            stage = "approved-relaunch";
          }
          await sim("terminate", [bundle]);
          beginRelaunch();
          await start();
          mark("RELAUNCHED_AFTER_APPROVAL");
        },
        correct,
        retryLaunch,
        manualResume,
        verifyExpiryDispatch,
      ),
      new Promise((_, reject) => {
        timeout.addEventListener("abort", () => reject(new Error("handshake-timeout")), {
          once: true,
        });
      }),
    ])
      .catch((error) => {
        if (manualTap) {
          const labels = reportReconnect();
          if (process.env.APPROVAL_CASE === "expiry") {
            mark("FAILURE_STAGE_" + expiryDispatch(labels));
          }
          throw error;
        }
        const text = logText();
        if (text.includes(attempt)) {
          mark("CLIENT_ATTEMPT");
        }
        if (text.includes(connected)) {
          mark("CLIENT_CONNECTED_LOG");
        }
        throw error;
      })
      .finally(() => {
        if (observer) {
          observer.kill();
          const labels = afterReconnect(observed.join("\n"), manualTap, port);
          const outcome = labels.length ? expiryDispatch(labels) : "UNOBSERVED";
          writeSync(3, "IOS_SYSTEM_DISPATCH=" + outcome + "\n");
        }
      });
    stage = "app-confirmation";
    const expectedLog = proof.rejected ? "] gateway connect error:" : connected;
    for (let n = 0; n < 240 && !logText().includes(expectedLog); n++) {
      await delay(250);
    }
    const text = logText();
    assert(
      text.includes(attempt) && text.indexOf(expectedLog) > text.indexOf(attempt),
      "client-log",
    );
    if (proof.rejected) {
      assert(!text.includes(connected), "unexpected-connection");
      mark("CLIENT_ERROR_LOG");
    } else {
      mark("CLIENT_CONNECTED_LOG");
    }
    stage = "sqlite";
    checkDatabase(database, proof);
    if (recovery) {
      assert(
        (await sim("get_app_container", [bundle, "data"])) === data &&
          (await sim("get_app_container", [bundle, "app"])) === installed &&
          inode(binary) === appInode &&
          inode(database) === dbInode,
        "installation-changed",
      );
      mark("SAME_INSTALL_AND_DATABASE");
    }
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
