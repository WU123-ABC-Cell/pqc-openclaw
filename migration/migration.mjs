// Linux x64, controlled single writer. Never infer a legacy owner from a directory name.
import fs from "node:fs";
import path from "node:path";
import { archive } from "./legacy-archive.mjs";
import { id, inspect, restore, check, known, artifact } from "./legacy-journal.mjs";
const stat = (p) => fs.lstatSync(p, { throwIfNoEntry: false });
function privateEntries(p) {
  const st = stat(p);
  check(st?.isDirectory() && st.uid === process.getuid() && (st.mode & 0o077) === 0);
  return fs.readdirSync(p);
}
function legacy(root, slot) {
  const home = path.dirname(root),
    active = path.join(home, "record"),
    rotation = path.join(home, "rotation");
  privateEntries(home);
  const names = privateEntries(root);
  const rotating = Boolean(stat(rotation));
  if (!rotating && (!stat(active) || privateEntries(active).length === 0)) {
    check(stat(active) || !stat(path.join(home, "history")));
    for (const name of names) {
      if (known(root, name)) {
        continue;
      }
      check(artifact(root, name, id));
    }
    return { state: "ready" };
  }
  const owner = slot(root, id);
  check(!stat(path.join(owner.base, "rotation")) && privateEntries(owner.journal).length === 0);
  if (rotating) {
    return { state: "rotating", owner, active };
  }
  const proof = inspect(root, active);
  check(proof.base.names.targetName === owner.id && proof.prepared);
  return { state: proof.state, proof, owner, active };
}
export function admit(root, requested, slot) {
  const current = legacy(root, slot);
  if (current.state === "ready") {
    return new Set();
  }
  check(current.proof && requested !== current.owner.id);
  const { stage, backup } = current.proof.base.names;
  return new Set([stage, backup]);
}
export function operate(root, requested, slot, action, missing) {
  try {
    check(requested === id);
    const { state, owner, active } = legacy(root, slot);
    if (state === "ready" || action === "classify") {
      return { state };
    }
    if (action === "legacy-restore") {
      if (state !== "restore-eligible") {
        return { state };
      }
      return restore(root, active, missing);
    }
    check(action === "migrate");
    if (!["rotating", "complete", "original-restored"].includes(state)) {
      return { state };
    }
    return archive(owner, root, active, missing);
  } catch {
    return { state: "hold" };
  }
}
