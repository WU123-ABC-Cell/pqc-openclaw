// Qa Lab helper module supports vite behavior.
import path from "node:path";
import { defineConfig } from "vite";

const source = (file: string) => path.resolve(import.meta.dirname, "../../..", file);
const utf16 = source("packages/normalization-core/src/utf16-slice.ts");

export default defineConfig({
  root: path.resolve(import.meta.dirname),
  base: "./",
  resolve: {
    alias: {
      // QA Lab builds directly from source, before SDK or workspace dist files exist.
      "openclaw/plugin-sdk/text-utility-runtime": utf16,
      "openclaw/plugin-sdk/error-runtime": source("ui/src/lib/browser-error-runtime.ts"),
      "@openclaw/normalization-core/utf16-slice": utf16,
      "@openclaw/normalization-core/error-coercion": source(
        "packages/normalization-core/src/error-coercion.ts",
      ),
      "@openclaw/net-policy/redact-sensitive-url": source(
        "packages/net-policy/src/redact-sensitive-url.ts",
      ),
    },
  },
  build: {
    outDir: path.resolve(import.meta.dirname, "dist"),
    emptyOutDir: true,
  },
});
