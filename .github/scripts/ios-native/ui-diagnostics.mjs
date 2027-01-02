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

// Report only fixed milestones, never client-supplied data or credentials.
export function afterReconnect(text, tap, port) {
  const labels = new Set();
  let received = 0;
  let started = 0;
  for (const line of text.split("\n")) {
    const match = /^\[([0-9T:Z.-]+)\] (.*)$/.exec(line);
    if (!match || !(Date.parse(match[1]) >= tap)) {
      continue;
    }
    const msg = match[2];
    if (msg === "settings reconnect received") {
      received++;
      labels.add("ACTION_RECEIVED");
    }
    if (msg === "settings reconnect started") {
      started++;
      if (received !== 1) {
        labels.add("DISPATCH_OUT_OF_ORDER");
      }
      labels.add("TASK_STARTED");
    }
    if (msg === "settings reconnect unavailable" || msg === "settings reconnect superseded") {
      labels.add("DISPATCH_STOPPED");
    }
    if (msg === "local network access requested reason=connect_active_gateway") {
      labels.add("ACTIVE_TARGET");
    }
    if (msg === "local network access requested reason=connect_manual") {
      labels.add("MANUAL_TARGET");
    }
    const attempt = /^connect attempt epochMs=(\d+) url=ws:\/\/127\.0\.0\.1:(\d+)\/?$/.exec(msg);
    if (attempt && Number(attempt[1]) >= tap && Number(attempt[2]) === port) {
      labels.add("NODE_ATTEMPT");
    }
    if (msg === "gateway connected host=127.0.0.1 scheme=ws") {
      labels.add("NODE_CONNECTED");
    }
    if (msg === "operator gateway connected host=127.0.0.1 scheme=ws") {
      labels.add("OPERATOR_CONNECTED");
    }
  }
  if (received > 1 || started > 1) {
    labels.add("DUPLICATE_DISPATCH");
  }
  return [...labels];
}

export function singleSettingsDispatch(labels) {
  return (
    labels.includes("ACTION_RECEIVED") &&
    labels.includes("TASK_STARTED") &&
    !labels.some((name) =>
      ["DISPATCH_STOPPED", "DISPATCH_OUT_OF_ORDER", "DUPLICATE_DISPATCH"].includes(name),
    )
  );
}

// Read only this invocation's atomically published receipt. XCTest stdout may
// contain echoed messages, and the runner's Documents directory can persist.
export function expiryTap(receipt, started, finished, mode) {
  const match = /^IOS_MANUAL_RECONNECT_(TAP|PRESS)_(SETTINGS|DETAIL)_MS_(\d{13})$/.exec(receipt);
  const stamp = Number(match?.[3]);
  if (!match || match[1].toLowerCase() !== mode || stamp < started || stamp > finished) {
    throw new Error("invalid-expiry-tap");
  }
  return { stamp, gesture: match[1].toLowerCase(), row: match[2] };
}

export function expiryDispatch(labels) {
  if (singleSettingsDispatch(labels)) {
    return "ACKNOWLEDGED";
  }
  if (
    labels.some((tag) =>
      ["DISPATCH_STOPPED", "DISPATCH_OUT_OF_ORDER", "DUPLICATE_DISPATCH", "TASK_STARTED"].includes(
        tag,
      ),
    )
  ) {
    return "INVALID_DISPATCH";
  }
  return labels.includes("ACTION_RECEIVED") ? "NO_TASK" : "NO_RECEIPT";
}

// Do not persist the unified log, event metadata, or arbitrary application messages.
export function settingsEvent(line, pid) {
  try {
    const entry = JSON.parse(line);
    if (
      entry?.processID === pid &&
      entry.category === "GatewayDiag" &&
      typeof entry.eventMessage === "string" &&
      /^\[[0-9T:Z.-]+\] settings reconnect (received|started|unavailable|superseded)$/.test(
        entry.eventMessage,
      )
    ) {
      return entry.eventMessage;
    }
  } catch {
    // log stream may emit status lines outside the JSON records.
  }
  return null;
}
