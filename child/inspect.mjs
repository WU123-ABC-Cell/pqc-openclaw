import assert from "node:assert/strict";
// Read-only bridge to the same owner, journal and original tree checks as the installer.
import fs from "node:fs";
import path from "node:path";
import { forSlot } from "../migration/journal.mjs";
import { slot } from "../migration/owner.mjs";
const [name, ticket] = process.argv.slice(2);
assert.ok(["local-acceptance", "local-acceptance-more"].includes(name));
const root = path.join(process.env.HOME, "extensions");
const owner = slot(root, name);
// Caller owns the extensions lock. Never accept just a terminal filename:
// validate the entire sequence and the published tree using the installer's reader.
if (ticket === "--idle") {
  const pending = forSlot(owner).pending(root, owner.journal);
  const idle = pending === null || pending.state === "complete";
  console.log(JSON.stringify({ state: idle ? "clear" : "hold" }));
} else {
  assert.match(ticket, /^[a-f0-9]{32}$/);
  const box = path.join(owner.history, "interrupted-" + ticket);
  const exists = (p) => fs.lstatSync(p, { throwIfNoEntry: false }) !== undefined;
  const saved = path.join(box, "stage");
  const journal = path.join(box, "journal");
  const result = forSlot(owner).inspect(
    root,
    exists(journal) ? journal : owner.journal,
    exists(saved) ? saved : undefined,
  );
  assert.equal(result.state, "preparation-incomplete");
  assert.equal(result.phase, "preparing");
  assert.equal(result.prepared, null);
  console.log(JSON.stringify(result.base.names));
}
