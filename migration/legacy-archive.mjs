// Test-only single-writer archive for local-acceptance. No removal or overwrite.
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { isDeepStrictEqual as equal } from "node:util";
import { check, directory, flags, hash, inspect, key, pending } from "./legacy-journal.mjs";

const exists = (p) => fs.lstatSync(p, { throwIfNoEntry: false }) !== undefined;
function privateDir(p) {
  const st = fs.lstatSync(p, { bigint: true });
  check(st.isDirectory() && st.uid === BigInt(process.getuid()) && (st.mode & 0o077n) === 0n);
  return key(st);
}
function syncDir(p) {
  const fd = fs.openSync(p, flags);
  try {
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}
function loadNative() {
  const repo = createRequire(import.meta.url);
  const load = createRequire(repo.resolve("@openclaw/fs-safe-native-delete/atomic"));
  const name = "@openclaw/fs-safe-linux-x64-gnu";
  check(load(name + "/package.json").version === "0.21.2");
  const mod = load(name);
  check(typeof mod.renameNoReplaceWithIdentity === "function");
  return mod;
}
function move(native, source, target, sourceKey, fromKey, toKey) {
  const from = path.dirname(source),
    to = path.dirname(target);
  const fds = [];
  function retain(p, expected) {
    const fd = fs.openSync(p, flags);
    fds.push(fd);
    const stat = fs.fstatSync(fd, { bigint: true });
    check(key(stat) === expected && directory(p) === expected);
    return { fd, stat };
  }
  try {
    const a = retain(from, fromKey),
      b = retain(to, toKey);
    const { stat } = retain(source, sourceKey);
    check(!exists(target));
    native.renameNoReplaceWithIdentity(
      a.fd,
      path.basename(source),
      b.fd,
      path.basename(target),
      stat.dev,
      stat.ino,
    );
    fs.fsyncSync(a.fd);
    fs.fsyncSync(b.fd);
    check(!exists(source) && directory(target) === sourceKey);
  } finally {
    for (const fd of fds.toReversed()) {
      fs.closeSync(fd);
    }
  }
}
function nameFor(proof) {
  check(["complete", "original-restored"].includes(proof.state));
  check(/^\d+:\d+$/.test(proof.base.journal));
  return "legacy-" + proof.state + "-" + proof.base.journal.replace(":", "-");
}
function writeReceipt(box, data) {
  const fd = fs.openSync(path.join(box, "receipt.json"), "wx", 0o600);
  try {
    fs.writeFileSync(fd, JSON.stringify({ data, digest: hash(JSON.stringify(data)) }));
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  syncDir(box);
}
function readReceipt(box) {
  const file = path.join(box, "receipt.json");
  const stat = fs.lstatSync(file);
  check(
    stat.isFile() &&
      stat.nlink === 1 &&
      stat.size <= 8192 &&
      stat.uid === process.getuid() &&
      (stat.mode & 0o077) === 0,
  );
  const { data, digest } = JSON.parse(fs.readFileSync(file, "utf8"));
  check(hash(JSON.stringify(data)) === digest && data.box === privateDir(box));
  return data;
}
function fingerprint(dir) {
  return hash(
    JSON.stringify(
      fs
        .readdirSync(dir)
        .toSorted()
        .map((name) => {
          const p = path.join(dir, name);
          const st = fs.lstatSync(p, { bigint: true });
          check(st.isFile() && st.size <= 8192n && st.nlink === 1n);
          return [name, key(st), hash(fs.readFileSync(p))];
        }),
    ),
  );
}

export function archive(owner, root, active, missing = false) {
  if (process.platform !== "linux" || process.arch !== "x64") {
    return { state: "unsupported" };
  }
  const base = path.dirname(active);
  const box = path.join(base, "rotation"),
    history = owner.history;
  let dispatched = false;
  try {
    owner.confirm();
    check(root === owner.root);
    check(root === path.join(base, "extensions") && active === path.join(base, "record"));
    const baseKey = privateDir(base),
      rootKey = privateDir(root),
      historyKey = privateDir(history);
    let proof;
    if (!exists(box)) {
      const current = pending(root, active);
      if (!current) {
        return { state: "ready" };
      }
      if (!["complete", "original-restored"].includes(current.state)) {
        return current;
      }
      proof = inspect(root, active);
      check(!exists(path.join(history, nameFor(proof))));
      check(privateDir(active) === proof.base.journal);
    }
    if (missing) {
      return { state: "helper-unavailable" };
    }
    const native = loadNative();
    if (proof) {
      const frames = fingerprint(active);
      fs.mkdirSync(box, { mode: 0o700 });
      syncDir(base);
      writeReceipt(box, {
        proof,
        frames,
        owner: owner.key,
        box: privateDir(box),
        historyKey,
        baseKey,
      });
    }
    const receipt = readReceipt(box);
    const expected = receipt.proof;
    check(receipt.owner === owner.key && expected.base.names.targetName === owner.id);
    const dest = path.join(history, nameFor(expected));
    const retained = path.join(box, "retained-stage"),
      archived = path.join(box, "journal");
    const restored = expected.state === "original-restored";
    const verify = () => {
      owner.confirm();
      check(privateDir(base) === receipt.baseKey && baseKey === receipt.baseKey);
      check(privateDir(history) === receipt.historyKey && historyKey === receipt.historyKey);
      check(rootKey === expected.base.root && privateDir(root) === rootKey);
      check(equal(readReceipt(box), receipt) && !exists(dest));
      check(
        fs.readdirSync(box).every((n) => ["journal", "receipt.json", "retained-stage"].includes(n)),
      );
      const moved = exists(archived),
        packed = exists(retained);
      check(!packed || restored);
      check(!moved || packed === restored);
      if (moved && exists(active)) {
        check(privateDir(active) !== expected.base.journal && fs.readdirSync(active).length === 0);
      }
      const current = moved ? archived : active;
      check(privateDir(current) === expected.base.journal);
      check(equal(inspect(root, current, packed ? retained : undefined), expected));
      check(fingerprint(current) === receipt.frames);
    };
    verify();
    if (restored && !exists(retained)) {
      dispatched = true;
      move(
        native,
        path.join(root, expected.base.names.stage),
        retained,
        expected.base.stageKey,
        rootKey,
        receipt.box,
      );
      verify();
    }
    if (!exists(archived)) {
      dispatched = true;
      move(native, active, archived, expected.base.journal, baseKey, receipt.box);
      verify();
    }
    if (!exists(active)) {
      fs.mkdirSync(active, { mode: 0o700 });
      syncDir(base);
    }
    verify();
    dispatched = true;
    move(native, box, dest, receipt.box, baseKey, historyKey);
    check(equal(readReceipt(dest), receipt));
    check(fingerprint(path.join(dest, "journal")) === receipt.frames);
    check(!pending(root, active));
    return { state: "archived", outcome: expected.state, entry: path.basename(dest) };
  } catch {
    return { state: dispatched ? "archive-uncertain" : "hold" };
  }
}
