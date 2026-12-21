import { createHash } from "node:crypto";
// Single-writer Linux x64 experiment. Private per-attempt journal outside the plugin tree.
// Only the synthetic local plugin, regular files and directories are in scope.
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { isDeepStrictEqual as equal } from "node:util";
const { O_RDONLY, O_DIRECTORY, O_NOFOLLOW } = fs.constants;
const flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW;
export const id = "local-acceptance";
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
function validNames(names) {
  check(names.targetName === id && /^\.disabled-stage-[a-zA-Z0-9]{6}$/.test(names.stage));
  check(
    names.backup === null ||
      /^\.backup-[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(names.backup),
  );
}
function frame(dir, idx) {
  return path.join(dir, String(idx) + ".json");
}
function read(root, dir) {
  const count = fs.readdirSync(dir).length;
  check(count > 0 && count <= 8);
  let record;
  for (let index = 0; index < count; index++) {
    const file = frame(dir, index);
    const st = fs.lstatSync(file);
    check(
      st.isFile() &&
        st.nlink === 1 &&
        st.size <= 8192 &&
        st.uid === process.getuid() &&
        (st.mode & 0o077) === 0,
    );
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
export function inspect(root, dir, storedStage) {
  const { base, prepared, phase } = read(root, dir);
  const { names, old } = base;
  // Legacy single-owner proof, coexisting with a second known new-format plugin.
  check(
    fs
      .readdirSync(root)
      .every((name) => [names.stage, names.backup].includes(name) || known(root, name)),
  );
  const target = tree(path.join(root, id));
  const localStage = tree(path.join(root, names.stage));
  if (storedStage) {
    check(!localStage && phase === "backed-up" && old && equal(target, old));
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
export function identify(root, dir) {
  try {
    const { state, phase } = inspect(root, dir);
    return { state, phase };
  } catch {
    return { state: "hold" };
  }
}
// Explicit recovery only, never on startup. Keep the staged tree and journal.
// A missing acknowledgement must not cause an automatic retry.
export function restore(root, dir, missing = false) {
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

export { key, directory, flags, check, hash };
export function pending(root, dir) {
  try {
    directory(root);
    directory(dir);
    const retained = fs.readdirSync(root).some((name) => !known(root, name));
    if (!retained && fs.readdirSync(dir).length === 0) {
      return null;
    }
    return identify(root, dir);
  } catch {
    return { state: "hold" };
  }
}

const peer = id + "-more";

export function known(root, name) {
  if (name === id || name === peer) {
    return fs.lstatSync(path.join(root, name)).isDirectory();
  }
  if (name === ".openclaw-install-backups") {
    const dir = path.join(root, name);
    return fs.lstatSync(dir).isDirectory() && fs.readdirSync(dir).length === 0;
  }
  // Allow only the other fixture's exact new namespace while checking a legacy record.
  return artifact(root, name, peer);
}
export function artifact(root, name, owner) {
  const k = hash(owner);
  const stage = ".disabled-stage-" + k + "-",
    backup = ".backup-" + k + "-";
  const valid =
    (name.startsWith(stage) && /^[A-Za-z0-9]{6}$/.test(name.slice(stage.length))) ||
    (name.startsWith(backup) &&
      /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(name.slice(backup.length)));
  return valid && fs.lstatSync(path.join(root, name)).isDirectory();
}
