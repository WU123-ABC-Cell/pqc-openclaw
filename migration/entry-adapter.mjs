import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { isolatedPublisher, npmLock } from "../src/infra/entry-scope.ts";
import { groupPrefix } from "../src/infra/isolated-supervisor.ts";
import { archive } from "./archive.mjs";
import { forSlot } from "./journal.mjs";
import { slot } from "./owner.mjs";
import { publishPackage } from "./package-publish.mjs";
const repo = createRequire(import.meta.url);
const pilot = createRequire(repo.resolve("@openclaw/fs-safe-native-delete/atomic"));
const addonName = "@openclaw/fs-safe-linux-x64-gnu";

// Test-only binding observer. File operations use the actual native implementation.
export function withPublisher(run, trace) {
  return isolatedPublisher.run(async (request) => {
    const { mode, sourceHardlinks, hasDeps, preparePackage, warn, ...location } = request;
    trace.policy = { mode, sourceHardlinks, hasDeps };
    let owner;
    try {
      owner = slot(request.root, request.targetName);
    } catch {
      trace.blocked = "hold";
      return { ok: false, error: "transaction retained: hold" };
    }
    trace.owner = owner.key;
    const prior = archive(owner);
    trace.archive = prior;
    if (!["ready", "archived"].includes(prior.state)) {
      trace.blocked = prior.state;
      return { ok: false, error: "transaction retained: " + prior.state };
    }
    let errorResult;
    const journal = forSlot(owner);
    const record = journal.recorder(request.root, owner.journal);
    const report = await publishPackage({
      ...location,
      strict: true,
      owner,
      record(phase, names) {
        record(phase, names);
        if (phase !== "prepared" || !hasDeps) {
          return;
        }
        const held = npmLock.getStore();
        held.confirm(held.fd);
        const current = journal.inspect(request.root, owner.journal);
        if (
          current.state !== "not-published" ||
          current.phase !== "prepared" ||
          current.base.names.stage !== names.stage
        ) {
          throw new Error("unverified prepared stage");
        }
        const [program, ...args] = groupPrefix("accept-prepared");
        const reply = spawnSync(program, [...args, owner.id, names.stage], {
          timeout: 10000,
          stdio: ["ignore", "ignore", "pipe", held.fd],
        });
        if (reply.error || reply.status !== 0) {
          throw new Error("dependency handoff incomplete");
        }
        held.confirm(held.fd);
      },
      mode,
      sourceHardlinks,
      load() {
        if (pilot(addonName + "/package.json").version !== "0.21.2") {
          throw new Error("unexpected version");
        }
        const native = pilot(addonName);
        return {
          ownedTreeRemovalAvailable: (fd) => native.ownedTreeRemovalAvailable(fd),
          renameNoReplaceWithIdentity(...args) {
            const op =
              args[1] === request.targetName
                ? "backup"
                : args[1].startsWith(".backup-")
                  ? "restore"
                  : "publish";
            trace.events.push(op);
            return native.renameNoReplaceWithIdentity(...args);
          },
          async removeOwnedTree(...args) {
            trace.events.push("cleanup");
            return await native.removeOwnedTree(...args);
          },
        };
      },
      async preparePackage(input) {
        trace.events.push("prepare");
        const result = await preparePackage(input);
        if (!result.ok) {
          errorResult = result;
          throw new Error("preparation refused");
        }
        trace.events.push("validated");
      },
    });
    trace.report = report;
    if (errorResult) {
      return errorResult;
    }
    if (report.reason === "ok") {
      return { ok: true };
    }
    const message = [report.reason, report.publication, report.recovery, report.refusal]
      .filter(Boolean)
      .join(" / ");
    warn?.(message);
    if (report.publication === "published" && report.recovery === "cleanup-incomplete") {
      return { ok: true };
    }
    return { ok: false, error: message };
  }, run);
}
