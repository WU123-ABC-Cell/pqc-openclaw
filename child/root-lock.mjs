import { spawnSync } from "node:child_process";
// Isolated Linux x64 trial. All participating writers use this same directory inode.
import fs from "node:fs";
import path from "node:path";
const { O_RDONLY, O_DIRECTORY, O_NOFOLLOW } = fs.constants;
function privateDirectory(stat) {
  return stat.isDirectory() && stat.uid === BigInt(process.getuid()) && (stat.mode & 0o077n) === 0n;
}
export async function withRootLock(root, work) {
  const unavailable = { state: "lock-unavailable" };
  if (process.platform !== "linux" || process.arch !== "x64" || !path.isAbsolute(root)) {
    return unavailable;
  }
  let fd;
  try {
    let expected;
    function confirm(selected = fd) {
      if (selected !== fd) {
        throw new Error("unrelated lock descriptor");
      }
      const held = fs.fstatSync(fd, { bigint: true });
      if (!privateDirectory(held) || held.dev !== expected.dev || held.ino !== expected.ino) {
        throw new Error("lock descriptor changed");
      }
      const actual = fs.lstatSync(root, { bigint: true });
      if (
        !privateDirectory(actual) ||
        actual.ino !== expected.ino ||
        actual.dev !== expected.dev ||
        fs.realpathSync(root) !== root
      ) {
        throw new Error("installation directory changed");
      }
    }
    try {
      fd = fs.openSync(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
      expected = fs.fstatSync(fd, { bigint: true });
      if (!privateDirectory(expected)) {
        return unavailable;
      }
      confirm();
      // The shared open file description stays locked after the short-lived helper exits.
      const result = spawnSync("/usr/bin/flock", ["-x", "-n", "-E", "75", "3"], {
        stdio: ["ignore", "ignore", "pipe", fd],
        env: { LC_ALL: "C" },
        timeout: 5000,
      });
      if (result.error || result.signal) {
        return unavailable;
      }
      if (result.status === 75) {
        return { state: "busy" };
      }
      if (result.status !== 0) {
        return unavailable;
      }
      confirm();
      const records = path.join(path.dirname(root), "records");
      if (!privateDirectory(fs.lstatSync(records, { bigint: true }))) {
        return unavailable;
      }
      if (fs.lstatSync(path.join(records, ".dependency-running"), { throwIfNoEntry: false })) {
        return { state: "group-unresolved" };
      }
    } catch {
      return unavailable;
    }
    // Keep the descriptor until all asynchronous publication and cleanup has settled.
    return await work(confirm, fd);
  } finally {
    if (fd !== undefined) {
      fs.closeSync(fd);
    }
  }
}
