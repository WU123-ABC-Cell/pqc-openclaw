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
