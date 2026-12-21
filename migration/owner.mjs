import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { isDeepStrictEqual } from "node:util";
import { admit } from "./migration.mjs";

function requireValid(value) {
  if (!value) {
    throw new Error("unverified plugin slot");
  }
}
function privateKey(dir) {
  const st = fs.lstatSync(dir, { bigint: true });
  requireValid(
    st.isDirectory() && st.uid === BigInt(process.getuid()) && (st.mode & 0o077n) === 0n,
  );
  return st.dev + ":" + st.ino;
}
// Test scope: plain local plugin names only. Use the resolved target basename, not a prefix.
export function slot(root, id, initialize = false) {
  requireValid(
    typeof id === "string" &&
      /^[a-z][a-z0-9-]{0,63}$/.test(id) &&
      path.basename(root) === "extensions",
  );
  const key = createHash("sha256").update(id).digest("hex");
  const parent = path.join(path.dirname(root), "records");
  const base = path.join(parent, key),
    journal = path.join(base, "record"),
    history = path.join(base, "history");
  const info = path.join(base, "owner.json");
  const rootKey = privateKey(root),
    parentKey = privateKey(parent);
  if (initialize) {
    fs.mkdirSync(base, { mode: 0o700 });
    for (const dir of [journal, history]) {
      fs.mkdirSync(dir, { mode: 0o700 });
    }
  }
  const expected = {
    id,
    key,
    rootKey,
    parentKey,
    baseKey: privateKey(base),
    historyKey: privateKey(history),
  };
  if (initialize) {
    fs.writeFileSync(info, JSON.stringify(expected), { mode: 0o600, flag: "wx" });
  }
  function confirm() {
    const st = fs.lstatSync(info);
    requireValid(
      st.isFile() &&
        st.nlink === 1 &&
        st.size <= 1024 &&
        st.uid === process.getuid() &&
        (st.mode & 0o077) === 0,
    );
    requireValid(isDeepStrictEqual(JSON.parse(fs.readFileSync(info, "utf8")), expected));
    requireValid(
      privateKey(root) === rootKey &&
        privateKey(parent) === parentKey &&
        privateKey(base) === expected.baseKey &&
        privateKey(history) === expected.historyKey,
    );
  }
  confirm();
  const stagePrefix = ".disabled-stage-" + key + "-",
    backupPrefix = ".backup-" + key + "-";
  function retained() {
    confirm();
    const exceptions = admit(root, id, slot);
    const own = [];
    for (const name of fs.readdirSync(root)) {
      if (exceptions.has(name)) {
        continue;
      }
      if (name.startsWith(stagePrefix) || name.startsWith(backupPrefix)) {
        own.push(name);
      } else if (name.startsWith(".disabled-stage-") || name.startsWith(".backup-")) {
        // Unassigned legacy artifacts cannot be attributed safely.
        requireValid(/^\.(?:disabled-stage|backup)-[a-f0-9]{64}-/.test(name));
      }
    }
    return own;
  }
  return Object.freeze({
    id,
    root,
    key,
    base,
    journal,
    history,
    stagePrefix,
    backupPrefix,
    confirm,
    retained,
  });
}
