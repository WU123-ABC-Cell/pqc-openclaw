// Isolated Linux fixture adapter, not a production installer. Inputs are local synthetic packages.
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { encodePluginInstallDirName } from "../src/plugins/install-paths.ts";
import { loadPluginManifest } from "../src/plugins/manifest.ts";
import { identity, publish } from "./publish.mjs";

const repo = createRequire(new URL("../package.json", import.meta.url));
const { movePathWithCopyFallback } = repo("@openclaw/fs-safe/atomic");

// Read-only admission for an existing install. This does not make nlink + rename atomic.
function checkTree(dir, allow) {
  const pending = [dir];
  let total = 1;
  while (pending.length) {
    const entry = pending.pop();
    const stat = fs.lstatSync(entry);
    if (stat.isDirectory()) {
      const handle = fs.opendirSync(entry);
      try {
        for (let row; (row = handle.readSync());) {
          if (++total > 50000) {
            throw new Error("tree-limit");
          }
          pending.push(path.join(entry, row.name));
        }
      } finally {
        handle.closeSync();
      }
    } else if (stat.isFile()) {
      if (!allow && stat.nlink > 1) {
        throw new Error("hardlink");
      }
    } else if (!stat.isSymbolicLink()) {
      throw new Error("unsupported-entry");
    }
  }
}

function checkManifest(dir, id) {
  const parsed = loadPluginManifest(dir);
  if (!parsed.ok || encodePluginInstallDirName(parsed.manifest.id) !== id) {
    throw new Error("manifest");
  }
}

export async function publishPackage({
  source,
  sourceHardlinks = "reject",
  preparePackage,
  ...options
}) {
  if (!["reject", "package-manager"].includes(sourceHardlinks)) {
    throw new Error("invalid-policy");
  }
  const allow = sourceHardlinks === "package-manager";
  const target = path.join(options.root, options.targetName);
  let refusal;
  const report = await publish({
    ...options,
    async prepare(stage) {
      const stageId = identity(stage);
      const confirm = () => {
        for (const [entry, expected] of [
          [options.root, options.expectedRoot],
          [stage, stageId],
        ]) {
          const { dev, ino } = identity(entry);
          if (dev !== expected.dev || ino !== expected.ino) {
            throw new Error("identity-mismatch");
          }
        }
      };
      try {
        const input = fs.mkdtempSync(path.join(stage, ".prepared-"));
        await fs.promises.cp(source, input, { recursive: true, verbatimSymlinks: true });
        await preparePackage?.(input);
        confirm();
        if (options.mode === "update") {
          const prior = fs.lstatSync(target, { throwIfNoEntry: false });
          if (prior) {
            if (!prior.isDirectory()) {
              throw new Error("invalid-prior");
            }
            checkTree(target, allow);
          }
        }
        checkTree(input, allow);
        checkManifest(input, options.targetName);
        // Keep the original stage handle. Copy into fresh inodes under reject policy.
        for (const name of fs.readdirSync(input)) {
          const to = path.join(stage, name);
          if (fs.lstatSync(to, { throwIfNoEntry: false })) {
            throw new Error("stage-collision");
          }
          await movePathWithCopyFallback({
            from: path.join(input, name),
            to,
            assertBeforeMutation: confirm,
            sourceHardlinks: allow ? "allow" : "reject",
          });
        }
        confirm();
        fs.rmdirSync(input);
        checkTree(stage, allow);
        checkManifest(stage, options.targetName);
      } catch (error) {
        refusal = error.code ?? error.message;
        throw error;
      }
    },
  });
  return refusal ? { ...report, refusal } : report;
}
