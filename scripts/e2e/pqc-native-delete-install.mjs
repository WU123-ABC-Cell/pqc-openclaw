import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { createRequire } from "node:module";
import path from "node:path";

const [mode, availability] = process.argv.slice(2);
assert.ok(mode === "default" || mode === "strict");
assert.ok(availability === "present" || availability === "missing");
assert.equal(process.platform, "linux");
assert.equal(process.arch, "x64");
assert.equal(process.env.OPENCLAW_APPLY_PATCH_NATIVE_DELETE, mode === "strict" ? "1" : undefined);

const requireFromConsumer = createRequire(import.meta.url);
const sdkEntry = requireFromConsumer.resolve("openclaw/plugin-sdk/agent-harness");
const packageDir = path.join(process.cwd(), "node_modules", "openclaw");
assert.ok(sdkEntry.startsWith(packageDir + path.sep));
await assert.rejects(fs.lstat(path.join(packageDir, "dist", "openclaw-install-guard")), {
  code: "ENOENT",
});

const requireFromSdk = createRequire(sdkEntry);
const pilot = "@openclaw/fs-safe-native-delete";
const nativeAddon = "@openclaw/fs-safe-linux-x64-gnu";
const requireFromPilot = createRequire(requireFromSdk.resolve(pilot + "/root"));
let bindingPath;
if (availability === "present") {
  const pilotManifest = requireFromSdk(pilot + "/package.json");
  const addonManifest = requireFromPilot(nativeAddon + "/package.json");
  assert.equal(addonManifest.version, pilotManifest.optionalDependencies[nativeAddon]);
  bindingPath = requireFromPilot.resolve(nativeAddon);
  assert.ok(bindingPath.startsWith(path.join(process.cwd(), "node_modules") + path.sep));
  assert.equal(requireFromPilot.cache[bindingPath], undefined);
} else {
  assert.throws(() => requireFromPilot.resolve(nativeAddon), { code: "MODULE_NOT_FOUND" });
}

const { createOpenClawCodingTools } = await import("openclaw/plugin-sdk/agent-harness");
const fixture = await fs.mkdtemp(path.join(process.env.OPENCLAW_STATE_DIR, "apply-patch-"));
const work = path.join(fixture, "workspace");
const shouldRefuse = mode === "strict" && availability === "missing";
const patch = (...lines) => ["*** Begin Patch", ...lines, "*** End Patch"].join("\n");
const assertAbsent = (file) => assert.rejects(fs.lstat(file), { code: "ENOENT" });

try {
  await fs.mkdir(work);
  const tool = createOpenClawCodingTools({
    cwd: work,
    workspaceDir: work,
    agentDir: fixture,
    senderIsOwner: true,
    config: {
      agents: { defaults: { sandbox: { mode: "off" } } },
      plugins: { enabled: false },
      tools: { profile: "full", exec: { applyPatch: { enabled: true, workspaceOnly: true } } },
    },
    toolConstructionPlan: {
      includeBaseCodingTools: false,
      includeShellTools: true,
      includeOpenClawTools: false,
      includeChannelTools: false,
      includePluginTools: false,
    },
  }).find((candidate) => candidate.name === "apply_patch");
  assert.ok(tool, "installed SDK must advertise apply_patch");

  const absentParent = "new-target-parent";
  const existingParent = "existing-target-parent";
  await fs.mkdir(path.join(work, existingParent));
  for (const parent of [absentParent, existingParent]) {
    const source = parent + "-source.txt";
    const destination = parent + "/target.txt";
    await fs.writeFile(path.join(work, source), "before\n");
    const input = patch(
      "*** Update File: " + source,
      "*** Move to: " + destination,
      "@@",
      "-before",
      "+after",
    );
    if (shouldRefuse) {
      await assert.rejects(tool.execute("move", { input }), { code: "helper-unavailable" });
      assert.equal(await fs.readFile(path.join(work, source), "utf8"), "before\n");
      await assertAbsent(path.join(work, destination));
      if (parent === absentParent) {
        await assertAbsent(path.join(work, parent));
      }
    } else {
      await tool.execute("move", { input });
      assert.equal(await fs.readFile(path.join(work, destination), "utf8"), "after\n");
      await assertAbsent(path.join(work, source));
    }
  }

  const single = path.join(work, "single.txt");
  await fs.writeFile(single, "before\n");
  const deleteSingle = () =>
    tool.execute("delete", { input: patch("*** Delete File: single.txt") });
  if (shouldRefuse) {
    await assert.rejects(deleteSingle, { code: "helper-unavailable" });
    assert.equal(await fs.readFile(single, "utf8"), "before\n");
  } else {
    await deleteSingle();
    await assertAbsent(single);
  }

  if (bindingPath) {
    assert.equal(Boolean(requireFromPilot.cache[bindingPath]?.loaded), mode === "strict");
  }
  console.log(`apply_patch installed package: ${mode}, addon ${availability}: passed`);
} finally {
  await fs.rm(fixture, { recursive: true, force: true });
}
