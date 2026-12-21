import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { withRootLock } from "../child/root-lock.mjs";
import { withPublisher } from "../migration/entry-adapter.mjs";
import { slot } from "../migration/owner.mjs";
// Private isolated archive probe. No CLI, package export or runtime setting registers this entry.
import pinned from "../pilot-pins.json" with { type: "json" };
import { npmLock } from "../src/infra/entry-scope.ts";
import { groupPrefix } from "./infra/isolated-supervisor.ts";
import { installPluginFromPath } from "./plugins/install.ts";
const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), "pqc-install-pilot");
function checkTools() {
  if (fs.realpathSync(dir) !== dir) {
    throw new Error("path");
  }
  for (const [name, digest] of Object.entries(pinned)) {
    const file = path.join(dir, name);
    const st = fs.lstatSync(file);
    if (
      !st.isFile() ||
      st.nlink !== 1 ||
      st.size > 1024 * 1024 ||
      (st.mode & 0o022) !== 0 ||
      createHash("sha256").update(fs.readFileSync(file)).digest("hex") !== digest
    ) {
      throw new Error(name);
    }
  }
  const nodeRequire = createRequire(import.meta.url);
  const binding = createRequire(nodeRequire.resolve("@openclaw/fs-safe-native-delete/atomic"));
  const mod = "@openclaw/fs-safe-linux-x64-gnu";
  if (
    binding(mod + "/package.json").version !== "0.21.2" ||
    typeof binding(mod).renameNoReplaceWithIdentity !== "function"
  ) {
    throw new Error("binding");
  }
  const [command, ...args] = groupPrefix("check");
  const probe = spawnSync(command, args, { encoding: "utf8", timeout: 5000 });
  if (probe.error || probe.status !== 0 || probe.stdout.trim() !== "ready") {
    throw new Error("helper");
  }
}
export async function trial({
  enabled = false,
  mode = "install",
  source,
  id = "local-acceptance",
}) {
  if (!enabled || process.platform !== "linux" || process.arch !== "x64") {
    return { state: "disabled" };
  }
  const home = process.env.HOME,
    root = path.join(home, "extensions");
  if (!["local-acceptance", "local-acceptance-more"].includes(id)) {
    return { state: "refused" };
  }
  if (
    path.basename(path.dirname(home)) !== "lab-homes" ||
    !/^trial-[a-z0-9_]+$/.test(path.basename(home)) ||
    source !== path.join(home, "input.tgz") ||
    !["init", "install", "update"].includes(mode)
  ) {
    return { state: "refused" };
  }
  return withRootLock(root, async (confirm, fd) => {
    try {
      checkTools();
      confirm(fd);
    } catch {
      return { state: "tools-unavailable" };
    }
    if (
      [".dependency-failed-", ".dependency-ready-"].some((prefix) =>
        fs.lstatSync(path.join(home, "records", prefix + id), { throwIfNoEntry: false }),
      )
    ) {
      return { state: "dependency-pending" };
    }
    if (mode === "init") {
      slot(root, id, true);
      return { state: "initialized" };
    }
    const trace = { events: [] };
    const result = await npmLock.run({ root, fd, confirm }, () =>
      withPublisher(
        () =>
          installPluginFromPath({
            path: source,
            mode,
            extensionsDir: root,
            expectedPluginId: id,
            requirePluginManifest: true,
          }),
        trace,
      ),
    );
    return {
      state: result.ok ? "published" : "refused",
      result,
      events: trace.events,
      policy: trace.policy,
      archive: trace.archive,
    };
  });
}
