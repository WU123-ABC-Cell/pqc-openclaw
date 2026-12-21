// Linux x64 private lab. Explicitly preserve a complete old version, never resume deletion.
import fs from "node:fs";
import path from "node:path";
import { isDeepStrictEqual as equal } from "node:util";
import { move, loadNative, syncDir } from "../migration/archive.mjs";
import { forSlot, check, hash } from "../migration/journal.mjs";
import { slot } from "../migration/owner.mjs";
import { home, root, stat, directory, read, pair, evidence } from "./publication-evidence.mjs";
import { withRootLock } from "./root-lock.mjs";

const intent = "published-intent.json";
function encode(facts, gate, next) {
  const data = { version: 1, kind: "preserve-published-update", facts, gate, next };
  const text = JSON.stringify({ data, digest: hash(JSON.stringify(data)) });
  check(Buffer.byteLength(text) <= 8192);
  return text;
}

function processTicket(action, id, ticket, confirm) {
  confirm();
  const owner = slot(root, id);
  const { journal: active, base, history } = owner;
  const tx = forSlot(owner);
  const gate = path.join(base, "rotation");
  const dest = path.join(history, "published-" + ticket);
  const answer = (state) => ({ state, plugin: id, ticket });

  // Derive every path from the validated live owner and the witnessed journal.
  // Never read a pathname from a recovery request or from the intent.
  function inspect() {
    confirm();
    owner.confirm();
    const done = Boolean(stat(dest));
    check(!done || !stat(gate));
    const folder = done ? dest : stat(gate) ? gate : null;
    let step = -1,
      gateKey,
      nextKey,
      receiptKey;
    if (folder) {
      gateKey = directory(folder);
      const entries = fs.readdirSync(folder).toSorted();
      const layouts = [
        [intent, "next"],
        [intent, "next", "backup"],
        [intent, "next", "backup", "journal"],
        [intent, "backup", "journal"],
      ];
      step = layouts.findIndex((names) => equal(entries, names.toSorted()));
      check(step >= 0 && (!done || step === 3));
      if (step === 2) {
        check(!stat(active));
      }
      const next = step === 3 ? active : path.join(folder, "next");
      nextKey = directory(next);
      check(fs.readdirSync(next).length === 0);
    }
    const journal = step >= 2 ? path.join(folder, "journal") : active;
    const { proof, frames, keys, receipt, marker } = evidence(owner, ticket, journal, [6]);
    const stored = step >= 1 ? path.join(folder, "backup") : null;
    if (stored) {
      directory(stored);
    }
    const view = stored
      ? tx.inspectPublishedArchive(root, journal, stored)
      : tx.inspect(root, journal);
    const { old, names, stageKey } = view.base;
    check(view.state === "published" && view.phase === "published" && old && names.backup);
    check(names.stage === marker.data.stage && stageKey === pair(proof.stage[0]));
    check(directory(path.join(root, id)) === stageKey && !stat(path.join(root, names.stage)));
    check(directory(stored ?? path.join(root, names.backup)) === old.dir);
    const facts = {
      id,
      ticket,
      keys,
      frames,
      receipt: [receipt.key, receipt.digest],
      marker: [marker.key, marker.digest],
      view,
    };
    if (folder) {
      const record = read(path.join(folder, intent));
      check(record.text === encode(facts, gateKey, nextKey));
      receiptKey = record.key;
    }
    confirm();
    return { step, done, facts, gateKey, nextKey, receiptKey };
  }
  const initial = inspect();
  const { facts } = initial;
  const { keys, view } = facts;
  check(equal(inspect(), initial));
  if (initial.done) {
    return answer("archived");
  }
  if (action === "inspect") {
    return answer(initial.step < 0 ? "eligible" : "resumable");
  }
  const native = loadNative();
  check(equal(inspect(), initial));
  let current = initial;
  if (initial.step < 0) {
    // Existing installers already refuse an unrecognized rotation. Keep it in
    // place until the last atomic move publishes the entire archive.
    fs.mkdirSync(gate, { mode: 0o700 });
    syncDir(base);
    const gateKey = directory(gate);
    const next = path.join(gate, "next");
    fs.mkdirSync(next, { mode: 0o700 });
    const nextKey = directory(next);
    const payload = encode(facts, gateKey, nextKey);
    const fd = fs.openSync(path.join(gate, intent), "wx", 0o600);
    try {
      fs.writeFileSync(fd, payload);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    syncDir(gate);
    current = inspect();
    check(current.step === 0 && current.gateKey === gateKey && current.nextKey === nextKey);
    check(equal(current.facts, facts));
  }
  const { gateKey, nextKey } = current;
  const verify = () => check(equal(inspect(), current));
  const steps = [
    [
      path.join(root, view.base.names.backup),
      path.join(gate, "backup"),
      view.base.old.dir,
      keys.root,
      gateKey,
    ],
    [active, path.join(gate, "journal"), view.base.journal, keys.slot, gateKey],
    [path.join(gate, "next"), active, nextKey, gateKey, keys.slot],
    [gate, dest, gateKey, keys.slot, keys.history],
  ];
  // On restart a previous move may have succeeded before its directory sync.
  verify();
  for (const folder of [root, gate, base]) {
    syncDir(folder);
  }
  while (!current.done) {
    const [from, to, key, parent, destination] = steps[current.step];
    verify();
    move(native, from, to, key, parent, destination, verify);
    current =
      current.step === 3 ? { ...current, done: true } : { ...current, step: current.step + 1 };
    verify();
  }
  return answer("archived");
}

export async function explicit(action, id, ticket) {
  check(process.platform === "linux" && process.arch === "x64");
  check(fs.realpathSync(home) === home && path.basename(path.dirname(home)) === "lab-homes");
  check(/^trial-[a-z0-9_]+$/.test(path.basename(home)));
  directory(home);

  check(
    ["inspect", "archive"].includes(action) &&
      ["local-acceptance", "local-acceptance-more"].includes(id),
  );
  check(/^[a-f0-9]{32}$/.test(ticket));
  const result = await withRootLock(root, (confirm) => processTicket(action, id, ticket, confirm));
  return result.ticket === ticket ? result : { state: "hold" };
}
