import assert from "node:assert/strict";
import { test } from "node:test";
import { classifyUIFailure } from "./ui-diagnostics.mjs";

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
