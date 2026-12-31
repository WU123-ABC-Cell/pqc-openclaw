// XCTest output can contain the setup link, accessibility labels and private paths.
// Only fixed categories may leave the runner, even for an unreadable result bundle.
const categories = [
  ["unexpected-system-prompt", /unexpected-system-prompt/],
  ["no-enabled-connect-button", /no-enabled-connect-button/],
  ["no-enabled-reconnect-button", /no-enabled-reconnect-button/],
  ["product-not-in-foreground", /product-not-in-foreground/],
  [
    "runner-start",
    /failed to (?:launch|start).{0,250}?(?:test runner|testmanagerd)|early unexpected exit/i,
  ],
  [
    "runner-connection",
    /test runner.{0,250}?(?:lost|disconnect)|lost connection to.{0,250}?test|failed to establish communication/i,
  ],
  [
    "simulator",
    /failed to boot|simulator.{0,250}?(?:shutdown|unavailable)|CoreSimulatorService connection invalid/i,
  ],
  [
    "automation",
    /automation session|failed to (?:tap|scroll)|not hittable|failed to get matching snapshot/i,
  ],
  ["ui-timeout", /timed out|exceeded.{0,250}?time allowance/i],
  ["runner-crash", /crashed|signal (?:abort|segmentation)|unexpectedly exited/i],
];

export function classifyUIFailure(output, summary) {
  const failures = Array.isArray(summary?.testFailures) ? summary.testFailures : [];
  const messages = failures.map((item) => item?.failureText).filter((s) => typeof s === "string");
  const text = [output, ...messages].join("\n");
  const reason = categories.find(([, pattern]) => pattern.test(text))?.[0] ?? "unclassified";
  let execution = "unknown";
  if (summary?.totalTestCount === 0) {
    execution = "no-tests";
  } else if (summary?.failedTests > 0) {
    execution = "test-failed";
  } else if (summary?.passedTests === 1) {
    execution = "case-passed-command-failed";
  }
  return { reason, execution };
}
