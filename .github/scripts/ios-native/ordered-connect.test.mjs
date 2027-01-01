import assert from "node:assert/strict";
import test from "node:test";
import { orderedConnect } from "./ordered-connect.mjs";

for (const first of ["operator", "node"]) {
  const second = first === "node" ? "operator" : "node";
  test(first + " grant precedes release of a fragmented second connect", () => {
    const events = [];
    const gate = orderedConnect(first, (name) => events.push(name));
    const early = gate.route((data) => events.push(data));
    const late = gate.route((data) => events.push(data));
    early.write("a");
    early.identify(second);
    early.write("b");
    late.write("c");
    late.identify(first);
    late.write("d");
    assert.deepEqual(events, ["c", "d"]);
    assert.throws(() => gate.grant(second));
    gate.grant(first);
    early.write("e");
    assert.deepEqual(events, ["c", "d", first.toUpperCase() + "_FIRST", "a", "b", "e"]);
  });
  test(first + " grant before second arrival", () => {
    const events = [];
    const gate = orderedConnect(first, () => {});
    const route = gate.route((data) => events.push(data));
    gate.grant(first);
    route.identify(second);
    route.write("late");
    assert.deepEqual(events, ["late"]);
  });
}

for (const first of ["operator", "node"]) {
  const second = first === "node" ? "operator" : "node";
  const initial = (mark = () => {}) => orderedConnect(first, mark, { initialCorrection: true });
  test(first + " releases only the replacement when a queued socket dies", () => {
    const events = [];
    const send = (data) => events.push(data);
    const gate = initial(send);
    const lost = gate.route(send);
    lost.write("discard");
    lost.identify(second);
    lost.close();
    const fresh = gate.route(send);
    fresh.write("fresh");
    fresh.identify(second);
    lost.close();
    assert.throws(() => lost.write("late"), /closed-connect/);
    assert.deepEqual(events, [
      second.toUpperCase() + "_CLOSED_UNANSWERED",
      second.toUpperCase() + "_CLOSED_CONNECT_RETRY",
    ]);
    gate.grant(first);
    assert.deepEqual(events.slice(2), [first.toUpperCase() + "_FIRST", "fresh"]);
    fresh.answered();
  });
  test(first + " permits one fresh socket after an unanswered forwarded connect", () => {
    const gate = initial();
    const sent = [];
    gate.grant(first);
    for (const chunk of ["original", "retry"]) {
      const route = gate.route((data) => sent.push(data));
      route.write(chunk);
      route.identify(second);
      route.close();
    }
    assert.deepEqual(sent, ["original", "retry"]);
    assert.throws(() => gate.route(() => {}).identify(second), /connect-retry-limit/);
  });
  test(first + " rejects same-socket, overlapping and answered duplicates", () => {
    const gate = initial();
    const route = gate.route(() => {});
    gate.grant(first);
    route.identify(second);
    assert.throws(() => route.identify(second), /duplicate-connect/);
    assert.throws(() => gate.route(() => {}).identify(second), /duplicate-live-connect/);
    route.answered();
    route.close();
    assert.throws(() => gate.route(() => {}).identify(second), /duplicate-answered-connect/);
  });
  test(first + " never replaces the first role or a manual attempt", () => {
    for (const [gate, role] of [
      [initial(), first],
      [orderedConnect(first, () => {}), second],
    ]) {
      const route = gate.route(() => {});
      route.identify(role);
      route.close();
      assert.throws(() => gate.route(() => {}).identify(role), /duplicate-connect/);
    }
  });
}
