// Test-only decisions for one disposable simulator and its private Gateway.
import assert from "node:assert/strict";
import { setTimeout as sleep } from "node:timers/promises";

export function verifyRequest({ result, original, first, paired, pending }) {
  assert(["node", "operator"].includes(first), "order");
  const role = first === "node" ? "operator" : "node";
  assert(
    result.id === original.id &&
      result.publicKey === original.publicKey &&
      result.role === role &&
      result.requestId,
    "same-app-request",
  );
  assert(
    paired?.publicKey === result.publicKey &&
      paired.roles?.includes(first) &&
      paired.tokens?.[first] &&
      !paired.tokens[first].revokedAtMs &&
      !paired.tokens?.[role],
    "prior-grant",
  );
  const entries = pending.filter((entry) => entry.deviceId === result.id);
  const request = entries[0];
  assert(
    entries.length === 1 &&
      request.requestId === result.requestId &&
      request.publicKey === result.publicKey &&
      request.clientId === "openclaw-ios" &&
      request.role === role &&
      !request.roles?.some((value) => value !== role),
    "pending-request",
  );
  const scopes =
    role === "operator"
      ? [
          "operator.read",
          "operator.write",
          "operator.talk.secrets",
          "operator.admin",
          "operator.approvals",
          "operator.questions",
        ].sort()
      : [];
  assert.deepEqual([...result.scopes].sort(), scopes, "signed-scopes");
  assert.deepEqual([...(request.scopes ?? [])].sort(), scopes, "pending-scopes");
}

export async function waitForSession(session, timeout) {
  const stop = new AbortController();
  try {
    return await Promise.race([session, sleep(timeout, null, { signal: stop.signal })]);
  } finally {
    stop.abort();
  }
}

// A lost connection, missing scope, or generic RPC failure cannot prove expiry.
async function expectExpired(approve, id) {
  await assert.rejects(() => approve(id), {
    name: "GatewayClientRequestError",
    gatewayCode: "INVALID_REQUEST",
    message: "unknown requestId",
  });
}

export async function handleDecision({
  variant,
  original,
  verify,
  decide,
  checkRejected,
  restartRequest,
  reapply,
  approveStale,
  interrupt,
  restore,
  mark,
  delay = sleep,
}) {
  let result = original;
  await verify(original);
  switch (variant) {
    case "delay":
      mark("DELAY_STARTED");
      await delay(45000);
      await verify(original);
      mark("SAME_PENDING_AFTER_45S");
      break;
    case "reject":
      await decide("reject", original);
      mark("REJECTION_CONFIRMED");
      await checkRejected();
      await delay(150000);
      await checkRejected();
      mark("NO_REGRANT_OR_REQUEST_150S");
      result = await restartRequest();
      assert(result.requestId && result.requestId !== original.requestId, "reused-rejected-id");
      await verify(result);
      mark("DISTINCT_REQUEST_SAME_IDENTITY");
      break;
    case "expiry":
      mark("TTL_WAIT_STARTED");
      await delay(240000);
      await verify(original);
      mark("STILL_PENDING_240S");
      await delay(70000);
      await checkRejected();
      mark("EXPIRED_WITHOUT_GRANT");
      await expectExpired(approveStale, original.requestId);
      await checkRejected();
      mark("OLD_ID_REFUSED");
      result = await reapply();
      assert(result.requestId && result.requestId !== original.requestId, "reused-expired-id");
      await verify(result);
      mark("DISTINCT_REQUEST_SAME_IDENTITY");
      await expectExpired(approveStale, original.requestId);
      await verify(result);
      mark("STALE_APPROVAL_LEFT_NEW_PENDING");
      break;
    case "long":
      await interrupt();
      mark("LONG_OFFLINE_STARTED");
      // Exceed even ten 4s timeouts plus the full 98s backoff. The
      // original pairing request must still exist inside its 5min TTL.
      await delay(180000);
      await verify(original);
      mark("PENDING_UNCHANGED_180S");
      break;
    case "offline":
      await interrupt();
      mark("OFFLINE_PENDING");
      await delay(6000);
      await verify(original);
      break;
    default:
      throw new Error("unsupported-approval-case");
  }
  await decide("approve", result);
  mark(result.role === "operator" ? "OPERATOR_ROLE_APPROVED" : "NODE_ROLE_APPROVED");
  if (variant === "offline" || variant === "long") {
    mark("APPROVED_WHILE_OFFLINE");
    await delay(6000);
    restore();
    mark("NETWORK_RESTORED");
  }
}

// An already admitted observer may reopen its transport. A new signed
// request for the pending role or an approval poll must wait for the tap.
export function verifyPause({ first, events, restored, tap }) {
  assert(
    ["node", "operator"].includes(first) &&
      Number.isSafeInteger(restored) &&
      Number.isSafeInteger(tap) &&
      tap - restored >= 65000,
    "pause-window",
  );
  let reconnects = 0;
  for (const { at, role } of events) {
    if (at > tap) continue;
    assert(role === first, "premature-poll-or-retry");
    reconnects++;
  }
  return reconnects;
}
