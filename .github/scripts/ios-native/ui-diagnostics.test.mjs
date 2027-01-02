import assert from "node:assert/strict";
import { test } from "node:test";
import {
  afterReconnect,
  classifyUIFailure,
  singleSettingsDispatch,
  expiryDispatch,
  expiryTap,
  settingsEvent,
} from "./ui-diagnostics.mjs";

const privateText = "openclaw-debug://gateway?token=synthetic-canary";

test("returns only fixed labels for XCTest failures", () => {
  const summary = {
    totalTestCount: 1,
    failedTests: 1,
    testFailures: [{ failureText: "no-enabled-connect-button " + privateText }],
  };
  assert.deepEqual(classifyUIFailure("timed out " + privateText, summary), {
    execution: "test-failed",
    reason: "no-enabled-connect-button",
  });
});

test("separates no test execution from a failing UI assertion", () => {
  assert.deepEqual(
    classifyUIFailure("Failed to launch test runner " + privateText, { totalTestCount: 0 }),
    {
      execution: "no-tests",
      reason: "runner-start",
    },
  );
});

test("keeps command failures distinct from a successful test case", () => {
  assert.deepEqual(classifyUIFailure(privateText, { passedTests: 1, totalTestCount: 1 }), {
    execution: "case-passed-command-failed",
    reason: "unclassified",
  });
});

test("unreadable and malformed results do not leak output or assume zero tests", () => {
  for (const value of [undefined, null, { testFailures: [null, privateText] }]) {
    assert.deepEqual(classifyUIFailure(privateText, value), {
      execution: "unknown",
      reason: "unclassified",
    });
  }
});

test("reconnect milestones exclude old connections and other routes", () => {
  const tap = Date.parse("2027-01-01T00:00:01.000Z");
  const line = "[2027-01-01T00:00:02.000Z] ";
  const attempt = line + "connect attempt epochMs=" + tap + " url=ws://127.0.0.1:1234";
  const text = [
    "[2027-01-01T00:00:00.000Z] gateway connected host=127.0.0.1 scheme=ws",
    line + privateText,
    attempt + "0",
    attempt.replace(String(tap), String(tap - 1)),
    line + "local network access requested reason=connect_manual",
  ].join("\n");
  assert.deepEqual(afterReconnect(text, tap, 1234), ["MANUAL_TARGET"]);
  assert.deepEqual(afterReconnect(text + "\n" + attempt, tap, 1234), [
    "MANUAL_TARGET",
    "NODE_ATTEMPT",
  ]);
});

test("one Settings tap must reach the handler and start its task in order", () => {
  const tap = Date.parse("2027-01-02T00:00:01.000Z");
  const old = "[2027-01-02T00:00:00.000Z] settings reconnect received";
  const events = (...items) =>
    afterReconnect(
      [old, ...items.map((s) => "[2027-01-02T00:00:01.100Z] settings reconnect " + s)].join("\n"),
      tap,
      1234,
    );
  assert.equal(singleSettingsDispatch(events("received", "started")), true);
  for (const list of [
    [],
    ["started"],
    ["received"],
    ["started", "received"],
    ["received", "superseded"],
    ["received", "started", "received"],
    ["received", "started", "started"],
    ["received", "started", "unavailable"],
  ]) {
    assert.equal(singleSettingsDispatch(events(...list)), false);
  }
  assert.deepEqual(events(privateText), []);
});

test("expiry requires a fresh, unambiguous Reconnect driver receipt", () => {
  const stamp = 1800000000010;
  const marker = "IOS_MANUAL_RECONNECT_TAP_SETTINGS_MS_" + stamp;
  const read = (s) => expiryTap(s, stamp - 10, stamp + 10, "tap");
  assert.deepEqual(read(marker), { stamp, gesture: "tap", row: "SETTINGS" });
  const other = marker.replace("TAP_SETTINGS", "PRESS_DETAIL");
  assert.deepEqual(expiryTap(other, stamp, stamp, "press"), {
    stamp,
    gesture: "press",
    row: "DETAIL",
  });
  assert.throws(() => expiryTap(marker, stamp, stamp, "press"), /invalid-expiry-tap/);
  for (const invalid of [
    other,
    marker.replace("SETTINGS", "UNKNOWN"),
    marker + "0",
    marker + "\n" + marker,
    marker.replace("RECONNECT", "RESUME"),
    privateText,
  ]) {
    assert.throws(() => read(invalid), /^Error: invalid-expiry-tap$/);
  }
  assert.throws(() => expiryTap(marker, stamp + 1, stamp + 2, "tap"), /invalid-expiry-tap/);
  assert.throws(() => expiryTap(marker, stamp - 2, stamp - 1, "tap"), /invalid-expiry-tap/);
});

test("a passing UI action without a fresh client acknowledgement never counts as delivery", () => {
  const tap = Date.parse("2027-01-02T07:27:36.826Z");
  const old = "[2027-01-02T07:27:36.825Z] settings reconnect received";
  const labels = afterReconnect(old + "\n" + privateText, tap, 1234);
  assert.equal(expiryDispatch(labels), "NO_RECEIPT");
  assert.equal(expiryDispatch(["ACTION_RECEIVED"]), "NO_TASK");
  assert.equal(expiryDispatch(["TASK_STARTED"]), "INVALID_DISPATCH");
  const pair = ["ACTION_RECEIVED", "TASK_STARTED"];
  assert.equal(expiryDispatch(pair), "ACKNOWLEDGED");
  for (const flag of ["DISPATCH_STOPPED", "DISPATCH_OUT_OF_ORDER", "DUPLICATE_DISPATCH"]) {
    assert.equal(expiryDispatch([...pair, flag]), "INVALID_DISPATCH");
  }
});

test("system diagnostics only retain fixed events for the active client PID", () => {
  const message = "[2027-01-02T07:27:36.826Z] settings reconnect received";
  const record = (eventMessage, category = "GatewayDiag") =>
    JSON.stringify({ processID: 12, category, eventMessage, other: privateText });
  assert.equal(settingsEvent(record(message), 12), message);
  assert.equal(settingsEvent(record(message), 13), null);
  assert.equal(settingsEvent(record(message, "other"), 12), null);
  assert.equal(settingsEvent(record(message + privateText), 12), null);
  assert.equal(settingsEvent(privateText, 12), null);
});
