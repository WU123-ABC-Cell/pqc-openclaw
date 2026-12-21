// Private lab observer. A verified location never authorizes a write.
import fs from "node:fs";
import path from "node:path";
import { isDeepStrictEqual as equal } from "node:util";
import { forSlot, check } from "../migration/journal.mjs";
import { slot } from "../migration/owner.mjs";
import { stat, home, root, directory, pair, evidence } from "./publication-evidence.mjs";
import { withRootLock } from "./root-lock.mjs";

function observe(id, ticket, confirm, cleanup) {
  confirm();
  const owner = slot(root, id);
  const { journal, base } = owner;
  check(!stat(path.join(base, "rotation")));
  const { proof, frames, keys, receipt, marker } = evidence(
    owner,
    ticket,
    journal,
    cleanup ? [4, 5, 6, 7, 8] : [3, 5],
  );

  // The shared inspector verifies frame order, hashes and the live trees.
  const view = forSlot(owner).inspect(root, journal);
  const { names, stageKey, old } = view.base;
  check(names.stage === marker.data.stage && stageKey === pair(proof.stage[0]));
  const update = old !== null;
  const stage = path.join(root, names.stage);
  const target = path.join(root, id);
  const backup = update ? path.join(root, names.backup) : null;
  if (!update) {
    check(names.backup === null);
  }
  const present = backup !== null && Boolean(stat(backup));
  if (present) {
    check(directory(backup) === old.dir);
  }

  let observation;
  if (cleanup) {
    // The absence of the old tree is not a completion receipt.
    check(!stat(stage) && directory(target) === stageKey);
    if (view.phase === "published") {
      check(view.state === "published" && present === update);
    } else if (view.phase === "cleanup-intent") {
      check(update && view.state === "cleanup-uncertain");
    } else {
      check(view.phase === "complete" && view.state === "complete" && !present);
    }
    observation = !update ? "no-prior-version" : present ? "backup-retained" : "backup-absent";
  } else {
    check(view.phase === "publish-intent" && view.state === "publication-uncertain");
    check(present === update);
    const staged = Boolean(stat(stage));
    check(staged !== Boolean(stat(target)));
    check(directory(staged ? stage : target) === stageKey);
    observation = staged ? "staged-only" : "target-only";
  }
  confirm();
  return { view, frames, keys, receipt, marker, observation, mode: update ? "update" : "install" };
}

export async function diagnose(id, ticket, cleanup) {
  check(process.platform === "linux" && process.arch === "x64");

  check(fs.realpathSync(home) === home);
  check(
    path.basename(path.dirname(home)) === "lab-homes" &&
      /^trial-[a-z0-9_]+$/.test(path.basename(home)),
  );
  directory(home);

  check(
    ["local-acceptance", "local-acceptance-more"].includes(id) && /^[a-f0-9]{32}$/.test(ticket),
  );
  const result = await withRootLock(root, (confirm) => {
    const first = observe(id, ticket, confirm, cleanup);
    check(equal(first, observe(id, ticket, confirm, cleanup)));
    return { state: first.view.state, mode: first.mode, observation: first.observation };
  });
  return result.observation ? result : { state: "hold" };
}
