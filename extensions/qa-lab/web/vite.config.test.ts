import path from "node:path";
import { build } from "vite";
import { expect, it } from "vitest";

it("builds the QA Lab entry without optional SDK stubs or Node builtins", async () => {
  const result = await build({
    configFile: path.resolve(import.meta.dirname, "vite.config.ts"),
    logLevel: "silent",
    build: { write: false },
  });
  const outputs = Array.isArray(result) ? result : [result];
  const chunks = outputs.flatMap((output) =>
    "output" in output ? output.output.filter((file) => file.type === "chunk") : [],
  );
  expect(chunks.some((chunk) => chunk.isEntry)).toBe(true);
  for (const chunk of chunks) {
    expect(chunk.moduleIds.join("\n")).not.toMatch(/__vite-(?:optional-peer-dep|browser-external)/);
  }
}, 30_000);
