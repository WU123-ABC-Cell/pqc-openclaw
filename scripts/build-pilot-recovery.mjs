// Private offline pilot. Build the recovery entry before the package inventory is collected.
import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { isBuiltin } from "node:module";
import { build } from "esbuild";

const outdir = "dist/pqc-install-pilot";
const outfile = outdir + "/recover.mjs";
const result = await build({
  entryPoints: ["recover-entry.mjs"],
  outfile,
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node24",
  write: false,
  metafile: true,
});
const entry = result.metafile.outputs[outfile];
if (
  result.outputFiles.length !== 1 ||
  entry?.entryPoint !== "recover-entry.mjs" ||
  entry.imports.some(({ path }) => !isBuiltin(path)) ||
  !entry.inputs["child/publication-inspect.mjs"] ||
  !entry.inputs["child/archive-published.mjs"]
) {
  throw new Error("Unexpected recovery entry graph");
}
const bytes = result.outputFiles[0].contents;
await mkdir(outdir, { recursive: true });
await writeFile(outfile, bytes, { mode: 0o644 });
console.log("built", outfile, createHash("sha256").update(bytes).digest("hex"));
