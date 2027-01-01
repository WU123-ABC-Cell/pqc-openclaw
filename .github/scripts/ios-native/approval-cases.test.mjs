import assert from "node:assert/strict";
import test from "node:test";
import { verifyPause, handleDecision, verifyRequest, waitForSession } from "./approval-cases.mjs";

function fixture(first) {
  const role = first === "operator" ? "node" : "operator";
  const scopes =
    role === "node"
      ? []
      : [
          "operator.admin",
          "operator.approvals",
          "operator.questions",
          "operator.read",
          "operator.talk.secrets",
          "operator.write",
        ];
  const original = { id: "device", publicKey: "key", role, scopes, requestId: "old" };
  const paired = { publicKey: "key", roles: [first], tokens: { [first]: {} } };
  const events = [];
  let now = 0;
  let next = "new";
  const verify = (result) =>
    verifyRequest({
      result,
      original,
      first,
      paired,
      pending: [
        { ...original, requestId: result.requestId, deviceId: "device", clientId: "openclaw-ios" },
      ],
    });
  const run = (variant) =>
    handleDecision({
      variant,
      original,
      verify,
      mark: () => {},
      interrupt: () => events.push("drop"),
      restore: () => events.push("restore-" + now),
      delay: (ms) => {
        now += ms;
      },
      checkRejected: () => events.push("check-" + now),
      restartRequest: () => ({ ...original, requestId: next }),
      decide: (action, current) => events.push(action + "-" + current.requestId + "-" + now),
    });
  return {
    events,
    run,
    verify,
    original,
    paired,
    reuse: () => {
      next = "old";
    },
  };
}
for (const first of ["node", "operator"]) {
  test(
    first + " first outlasts the observer before approval and requires a manual retry",
    async () => {
      const f = fixture(first);
      await f.run("long");
      assert.deepEqual(f.events, ["drop", "approve-old-180000", "restore-186000"]);
      const events = [
        { role: first, at: 1001 },
        { role: f.original.role, at: 66001 },
      ];
      const check = (tap) => verifyPause({ first, events, restored: 1000, tap });
      assert.equal(check(66000), 1);
      assert.throws(() => check(65999), /pause-window/);
      assert.throws(() => check(66001), /premature/);
      events.push({ role: "poll", at: 65000 });
      assert.throws(() => check(66000), /premature/);
    },
  );
  test(first + " first waits 45 seconds before approval", async () => {
    const f = fixture(first);
    await f.run("delay");
    assert.deepEqual(f.events, ["approve-old-45000"]);
  });
  test(first + " first never approves a rejected request", async () => {
    const f = fixture(first);
    await f.run("reject");
    assert.deepEqual(f.events, ["reject-old-0", "check-0", "check-150000", "approve-new-150000"]);
    const other = fixture(first);
    other.reuse();
    await assert.rejects(other.run("reject"), /reused-rejected-id/);
    assert(!other.events.some((e) => e.startsWith("approve")));
  });
  test(first + " first approves strictly inside the outage", async () => {
    const f = fixture(first);
    await f.run("offline");
    assert.deepEqual(f.events, ["drop", "approve-old-6000", "restore-12000"]);
  });
  test(first + " first refuses identity changes, added scopes or pre-issued roles", () => {
    const f = fixture(first);
    assert.throws(() => f.verify({ ...f.original, publicKey: "other" }));
    assert.throws(() => f.verify({ ...f.original, scopes: [...f.original.scopes, "other"] }));
    f.paired.tokens[f.original.role] = {};
    assert.throws(() => f.verify(f.original));
  });
}
test("deadline distinguishes no result from a failed handshake", async () => {
  assert.equal(await waitForSession(new Promise(() => {}), 10), null);
  await assert.rejects(waitForSession(Promise.reject(new Error("denied")), 500), /denied/);
});
