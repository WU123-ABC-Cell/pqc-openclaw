// Build from the same child sources used by the isolated installer.
import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { isBuiltin } from "node:module";
import { build } from "esbuild";
import pins from "../pilot-pins.json" with { type: "json" };

const outdir = "dist/pqc-install-pilot";
const outfile = outdir + "/inspect.mjs";
const result = await build({
  entryPoints: ["child/inspect.mjs"],
  outfile,
  bundle: true,
  platform: "node",
  target: "node24",
  format: "esm",
  // The standalone bridge uses plain JavaScript. Keep the pinned bundle
  // independent of the app's TypeScript transform settings.
  tsconfigRaw: {},
  write: false,
  metafile: true,
});
const entry = result.metafile.outputs[outfile];
if (
  result.outputFiles.length !== 1 ||
  entry?.entryPoint !== "child/inspect.mjs" ||
  !entry.inputs["migration/journal.mjs"] ||
  !entry.inputs["migration/owner.mjs"] ||
  entry.imports.some(({ path }) => !isBuiltin(path))
) {
  throw new Error("Unexpected inspector entry graph");
}

const assets = new Map([
  ["inspect.mjs", result.outputFiles[0].contents],
  ["monitor.py", await readFile("child/monitor.py")],
  ["supervisor.py", await readFile("child/supervisor.py")],
]);
if (Object.keys(pins).length !== assets.size) {
  throw new Error("Unexpected pilot asset list");
}
for (const [name, data] of assets) {
  if (createHash("sha256").update(data).digest("hex") !== pins[name]) {
    throw new Error("Pilot asset mismatch: " + name);
  }
}
// Check the complete set before writing any asset.
await mkdir(outdir, { recursive: true });
for (const [name, data] of assets) {
  await writeFile(outdir + "/" + name, data, { mode: 0o644 });
  console.log("built", outdir + "/" + name, pins[name]);
}
