import { randomUUID } from "node:crypto";
// Standalone experiment. Only the caller's private, already validated fixture is in scope.
import fs from "node:fs";
import path from "node:path";

const { O_RDONLY, O_DIRECTORY, O_NOFOLLOW } = fs.constants;
const directoryFlags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW;
const bigint = { bigint: true };

export function identity(entry) {
  const stat = fs.lstatSync(entry, bigint);
  if (!stat.isDirectory()) {
    throw new Error("expected-directory");
  }
  return { dev: stat.dev, ino: stat.ino };
}

function same(left, right) {
  return left.dev === right.dev && left.ino === right.ino;
}

function confirm(entry, expected) {
  if (!same(identity(entry), expected)) {
    throw new Error("identity-mismatch");
  }
}

function observe(entry) {
  try {
    return identity(entry);
  } catch (error) {
    if (error.code === "ENOENT") {
      return undefined;
    }
    throw error;
  }
}

function checkName(name) {
  if (!name || name === "." || name === ".." || path.basename(name) !== name) {
    throw new Error("invalid-name");
  }
}

// Each dispatch records its outcome separately from any subsequent verification.
function rename(binding, rootFd, source, target, expected) {
  try {
    binding.renameNoReplaceWithIdentity(rootFd, source, rootFd, target, expected.dev, expected.ino);
  } catch {
    // A missing reply does not tell us whether the operation committed.
    return "indeterminate";
  }
  return "committed";
}

function result(publication, recovery, reason) {
  return { publication, recovery, reason };
}

export async function publish({
  strict = false,
  load,
  root,
  expectedRoot,
  targetName,
  mode,
  prepare,
  beforePublish = () => {},
  record,
  owner,
}) {
  if (!strict) {
    return result("not-published", "none", "compatibility-selected");
  }
  if (process.platform !== "linux" || process.arch !== "x64") {
    return result("not-published", "none", "unsupported-platform");
  }
  checkName(targetName);
  owner.confirm();
  if (root !== owner.root || targetName !== owner.id) {
    throw new Error("owner mismatch");
  }
  if (!["install", "update"].includes(mode)) {
    throw new Error("invalid-mode");
  }

  const handles = [];
  function retain(entry, expected) {
    const fd = fs.openSync(entry, directoryFlags);
    handles.push(fd);
    if (!same(fs.fstatSync(fd, bigint), expected)) {
      throw new Error("identity-mismatch");
    }
    confirm(entry, expected);
    return fd;
  }

  let publication = "not-published";
  let recovery = "none";
  let phase = "admission";
  try {
    const rootFd = retain(root, expectedRoot);
    const target = path.join(root, targetName);
    const original = observe(target);
    if (original && mode === "install") {
      return result(publication, recovery, "target-exists");
    }
    let binding;
    try {
      binding = load();
      if (
        typeof binding?.renameNoReplaceWithIdentity !== "function" ||
        (original &&
          (typeof binding.removeOwnedTree !== "function" ||
            binding.ownedTreeRemovalAvailable?.(rootFd) !== true))
      ) {
        return result(publication, recovery, "helper-unavailable");
      }
    } catch {
      return result(publication, recovery, "helper-unavailable");
    }

    const oldFd = original && retain(target, original);
    const backupName = owner.backupPrefix + randomUUID();
    const backup = path.join(root, backupName);
    // Only accept the private stage created for this attempt.
    phase = "prepare";
    confirm(root, expectedRoot);
    const stagePath = fs.mkdtempSync(path.join(root, owner.stagePrefix));
    const staged = { name: path.basename(stagePath), identity: identity(stagePath) };
    retain(stagePath, staged.identity);
    const mark = (journalPhase) =>
      record(journalPhase, {
        targetName,
        stage: staged.name,
        backup: original ? backupName : null,
      });
    mark("preparing");
    await prepare(stagePath);
    confirm(stagePath, staged.identity);
    confirm(root, expectedRoot);
    mark("prepared");
    if (original) {
      confirm(target, original);
      mark("backup-intent");
      if (rename(binding, rootFd, targetName, backupName, original) === "indeterminate") {
        return result(publication, "indeterminate", "backup-unknown");
      }
      recovery = "backup-preserved";
      confirm(root, expectedRoot);
      confirm(backup, original);
      mark("backed-up");
    }

    // Only failures known to precede the publish dispatch may trigger recovery.
    phase = "pre-publish";
    try {
      beforePublish();
      confirm(root, expectedRoot);
      confirm(stagePath, staged.identity);
      if (observe(target)) {
        return result(publication, recovery, "target-exists");
      }
    } catch {
      if (!original) {
        return result(publication, recovery, "publish-refused");
      }
      phase = "restore";
      confirm(root, expectedRoot);
      confirm(backup, original);
      if (observe(target)) {
        return result(publication, recovery, "restore-blocked");
      }
      if (rename(binding, rootFd, backupName, targetName, original) === "indeterminate") {
        return result(publication, "indeterminate", "restore-unknown");
      }
      recovery = "restored-unverified";
      confirm(root, expectedRoot);
      confirm(target, original);
      return result(publication, "restored", "publish-refused");
    }

    mark("publish-intent");
    if (rename(binding, rootFd, staged.name, targetName, staged.identity) === "indeterminate") {
      return result("indeterminate", recovery, "publish-unknown");
    }
    publication = "published";
    phase = "verify-publication";
    confirm(root, expectedRoot);
    confirm(target, staged.identity);
    mark("published");
    if (original) {
      phase = "cleanup";
      confirm(backup, original);
      recovery = "cleanup-incomplete";
      mark("cleanup-intent");
      const outcome = await binding.removeOwnedTree(rootFd, backupName, oldFd);
      if (outcome.errorCode || outcome.outcome !== "removed") {
        return result(publication, recovery, "cleanup-failed");
      }
      recovery = "cleaned";
    }
    mark("complete");
    return result(publication, recovery, "ok");
  } catch {
    return result(publication, recovery, phase + "-failed");
  } finally {
    for (const fd of handles.toReversed()) {
      fs.closeSync(fd);
    }
  }
}
