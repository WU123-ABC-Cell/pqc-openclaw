import { createHash } from "node:crypto";
// Single-writer Linux x64 experiment. Private per-attempt journal outside the plugin tree.
// Only the synthetic local plugin, regular files and directories are in scope.
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { isDeepStrictEqual as equal } from "node:util";
const { O_RDONLY, O_DIRECTORY, O_NOFOLLOW } = fs.constants;
const flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW;

const hash = (data) => createHash("sha256").update(data).digest("hex");
function check(value) {
  if (!value) {
    throw new Error("unverified");
  }
}
function key(st) {
  return st.dev + ":" + st.ino;
}
function directory(dir) {
  const st = fs.lstatSync(dir, { bigint: true });
  check(st.isDirectory());
  return key(st);
}
function tree(dir) {
  const stat = fs.lstatSync(dir, { bigint: true, throwIfNoEntry: false });
  if (!stat) {
    return null;
  }
  check(stat.isDirectory());
  const items = [];
  function walk(folder, depth) {
    check(depth < 24);
    for (const name of fs.readdirSync(folder).toSorted()) {
      const file = path.join(folder, name);
      const entry = fs.lstatSync(file, { bigint: true });
      check(items.length < 4096);
      const row = [path.relative(dir, file), key(entry), String(entry.mode), String(entry.nlink)];
      if (entry.isDirectory()) {
        items.push(row);
        walk(file, depth + 1);
      } else {
        check(entry.isFile() && entry.size < 8388608n);
        items.push([...row, hash(fs.readFileSync(file))]);
      }
    }
  }
  walk(dir, 0);
  return { dir: key(stat), digest: hash(JSON.stringify(items)) };
}
function phases(backup) {
  return backup
    ? [
        "preparing",
        "prepared",
        "backup-intent",
        "backed-up",
        "publish-intent",
        "published",
        "cleanup-intent",
        "complete",
      ]
    : ["preparing", "prepared", "publish-intent", "published", "complete"];
}
export function forSlot(owner) {
  const { id, stagePrefix, backupPrefix } = owner;
  function validNames(names) {
    owner.confirm();
    check(
      names.targetName === id &&
        names.stage.startsWith(stagePrefix) &&
        /^[a-zA-Z0-9]{6}$/.test(names.stage.slice(stagePrefix.length)),
    );
    check(
      names.backup === null ||
        (names.backup.startsWith(backupPrefix) &&
          /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(
            names.backup.slice(backupPrefix.length),
          )),
    );
  }
  function frame(dir, idx) {
    return path.join(dir, String(idx) + ".json");
  }
  function write(dir, index, data) {
    const encoded = JSON.stringify(data);
    const fd = fs.openSync(frame(dir, index), "wx", 0o600);
    try {
      fs.writeFileSync(fd, JSON.stringify({ data, digest: hash(encoded) }));
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    const parent = fs.openSync(dir, flags);
    try {
      fs.fsyncSync(parent);
    } finally {
      fs.closeSync(parent);
    }
  }
  function recorder(root, dir) {
    let base,
      prepared,
      count = 0;
    return (phase, names) => {
      check(root === owner.root && dir === owner.journal);
      validNames(names);
      check(phases(names.backup)[count] === phase);
      const stage = path.join(root, names.stage);
      if (!base) {
        const old = tree(path.join(root, id));
        check(Boolean(old) === Boolean(names.backup));
        base = {
          root: directory(root),
          journal: directory(dir),
          names,
          old,
          stageKey: directory(stage),
        };
      }
      check(
        directory(root) === base.root &&
          directory(dir) === base.journal &&
          equal(names, base.names),
      );
      if (phase === "prepared") {
        prepared = tree(stage);
      }
      if (phase === "backed-up") {
        check(equal(tree(path.join(root, names.backup)), base.old));
      }
      if (phase === "published") {
        check(equal(tree(path.join(root, id)), prepared));
      }
      write(dir, count++, { base, phase, prepared: prepared ?? null });
    };
  }
  function read(root, dir) {
    const count = fs.readdirSync(dir).length;
    check(count > 0 && count <= 8);
    let record;
    for (let index = 0; index < count; index++) {
      const file = frame(dir, index);
      const st = fs.lstatSync(file);
      check(st.isFile() && st.nlink === 1 && st.size <= 8192);
      const { data, digest } = JSON.parse(fs.readFileSync(file, "utf8"));
      check(hash(JSON.stringify(data)) === digest);
      const { base, prepared, phase } = data;
      validNames(base.names);
      check(base.root === directory(root) && base.journal === directory(dir));
      check(Boolean(base.old) === Boolean(base.names.backup));
      check(phases(base.names.backup)[index] === phase);
      check(!record || equal(record.base, base));
      check(index === 0 ? prepared === null : prepared?.dir === base.stageKey);
      check(index < 2 || equal(record.prepared, prepared));
      record = data;
    }
    return record;
  }
  function inspect(root, dir, storedStage, allowStoredPrepared = false) {
    const { base, prepared, phase } = read(root, dir);
    const { names, old } = base;
    check(
      root === owner.root &&
        owner.retained().every((name) => [names.stage, names.backup].includes(name)),
    );
    const target = tree(path.join(root, id));
    const localStage = tree(path.join(root, names.stage));
    if (storedStage) {
      check(
        !localStage &&
          (phase === "preparing" ||
            (allowStoredPrepared && phase === "prepared") ||
            (phase === "backed-up" && old && equal(target, old))),
      );
    }
    const stage = storedStage ? tree(storedStage) : localStage;
    const backup = names.backup ? tree(path.join(root, names.backup)) : null;
    const result = (state) => ({ state, phase, base, prepared });
    if (phase === "preparing") {
      check(equal(target, old) && !backup && stage?.dir === base.stageKey);
      return result("preparation-incomplete");
    }
    const staged = equal(stage, prepared);
    const backed = equal(backup, old);
    if (phase === "prepared") {
      check(equal(target, old) && !backup && staged);
      return result("not-published");
    }
    if (phase === "backup-intent") {
      check(staged && ((!backup && equal(target, old)) || (!target && backed)));
      return result("backup-uncertain");
    }
    if (phase === "backed-up") {
      check(staged && old);
      if (!backup && equal(target, old)) {
        return result("original-restored");
      }
      check(!target && backed);
      return result("restore-eligible");
    }
    if (phase === "publish-intent") {
      check(backed && ((!target && staged) || (equal(target, prepared) && !stage)));
      return result("publication-uncertain");
    }
    check(!stage && equal(target, prepared));
    if (phase === "published") {
      check(backed);
      return result("published");
    }
    if (phase === "cleanup-intent") {
      check(!backup || backed);
      return result("cleanup-uncertain");
    }
    check(phase === "complete" && !backup);
    return result("complete");
  }
  function identify(root, dir) {
    try {
      const { state, phase } = inspect(root, dir);
      return { state, phase };
    } catch {
      return { state: "hold" };
    }
  }
  // Explicit recovery only, never on startup. Keep the staged tree and journal.
  // A missing acknowledgement must not cause an automatic retry.
  function restore(root, dir, missing = false) {
    if (dir !== owner.journal || root !== owner.root) {
      return { state: "hold" };
    }
    const state = identify(root, dir);
    if (state.state !== "restore-eligible") {
      return state;
    }
    if (missing) {
      return { state: "helper-unavailable" };
    }
    const handles = [];
    let sent = false;
    try {
      const repo = createRequire(import.meta.url);
      const load = createRequire(repo.resolve("@openclaw/fs-safe-native-delete/atomic"));
      const native = load("@openclaw/fs-safe-linux-x64-gnu");
      const { base } = inspect(root, dir);
      function retain(file, expected) {
        const fd = fs.openSync(file, flags);
        handles.push(fd);
        const st = fs.fstatSync(fd, { bigint: true });
        check(key(st) === expected);
        return { fd, st };
      }
      const rootHandle = retain(root, base.root);
      const prior = retain(path.join(root, base.names.backup), base.old.dir);
      const current = inspect(root, dir);
      check(current.state === "restore-eligible" && equal(current.base, base));
      sent = true;
      native.renameNoReplaceWithIdentity(
        rootHandle.fd,
        base.names.backup,
        rootHandle.fd,
        id,
        prior.st.dev,
        prior.st.ino,
      );
      const result = identify(root, dir);
      check(result.state === "original-restored");
      return result;
    } catch {
      return { state: sent ? "restore-uncertain" : "hold" };
    } finally {
      for (const fd of handles.toReversed()) {
        fs.closeSync(fd);
      }
    }
  }

  function pending(root, dir) {
    try {
      directory(root);
      directory(dir);
      const retained = owner.retained().length > 0;
      if (!retained && fs.readdirSync(dir).length === 0) {
        return null;
      }
      return identify(root, dir);
    } catch {
      return { state: "hold" };
    }
  }

  // Only the explicit archive verifier may check a relocated old tree.
  // The ordinary inspector continues to require a live backup at published.
  function inspectPublishedArchive(root, dir, stored) {
    const { base, prepared, phase } = read(root, dir);
    check(phase === "published" && base.old && base.names.backup);
    check(root === owner.root && owner.retained().length === 0);
    check(!tree(path.join(root, base.names.backup)) && !tree(path.join(root, base.names.stage)));
    check(equal(tree(path.join(root, id)), prepared));
    check(equal(tree(stored), base.old));
    return { state: "published", phase, base, prepared };
  }
  return { recorder, inspect, identify, restore, pending, inspectPublishedArchive };
}
export { key, directory, flags, check, hash };
