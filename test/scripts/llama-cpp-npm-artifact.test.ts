import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { resolveLlamaCppNpmRuntimeUrl } from "../../scripts/lib/llama-cpp-npm-artifact.mjs";

const tag = "llama-runtime-v1";
const releaseApi = `https://api.github.com/repos/example/openclaw/releases/tags/${tag}`;

function mockFetch() {
  return vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("Unexpected fetch in fixture"));
}

function writeJson(file: string, value: unknown) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(value));
}

describe("llama-cpp runtime package origin", () => {
  let root: string;
  let archive: string;
  let bytes: Buffer;
  let asset: {
    browser_download_url: string;
    digest: string;
    name: string;
    size: number;
    state: string;
  };

  beforeAll(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), "openclaw-llama-origin-"));
    const patch = path.join(root, "patches/cmake-js@8.0.0.patch");
    fs.mkdirSync(path.dirname(patch));
    fs.writeFileSync(patch, "fixture patch");
    writeJson(path.join(root, "pnpm-lock.yaml"), {
      importers: {
        "extensions/llama-cpp": {
          optionalDependencies: { "node-llama-cpp": { version: "3.19.1" } },
        },
      },
      overrides: { "cmake-js@8.0.0>tar": "7.5.22", "simple-git": "3.35.2" },
      patchedDependencies: {
        "cmake-js@8.0.0": createHash("sha256").update(fs.readFileSync(patch)).digest("hex"),
      },
      snapshots: { "simple-git@3.35.2": { dependencies: { "@simple-git/argv-parser": "1.0.1" } } },
      packages: Object.fromEntries(
        [
          "node-llama-cpp@3.19.1",
          "cmake-js@8.0.0",
          "tar@7.5.22",
          "simple-git@3.35.2",
          "@simple-git/argv-parser@1.0.1",
        ].map((name) => [name, { resolution: { integrity: "sha512-fixture" } }]),
      ),
    });
    writeJson(path.join(root, "package/package.json"), {
      name: "node-llama-cpp",
      version: "3.19.1",
      dependencies: { "cmake-js": "8.0.0-pqc-test.1", "simple-git": "3.35.2" },
      bundledDependencies: ["cmake-js", "simple-git"],
    });
    const modules = path.join(root, "package/node_modules");
    writeJson(path.join(modules, "cmake-js/package.json"), { version: "8.0.0-pqc-test.1" });
    writeJson(path.join(modules, "cmake-js/node_modules/tar/package.json"), { version: "7.5.22" });
    writeJson(path.join(modules, "simple-git/package.json"), { version: "3.35.2" });
    writeJson(path.join(modules, "simple-git/node_modules/@simple-git/argv-parser/package.json"), {
      version: "1.0.1",
    });
    archive = path.join(root, "runtime.tgz");
    execFileSync("tar", ["-czf", archive, "package"], { cwd: root });
    bytes = fs.readFileSync(archive);
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    const name = `node-llama-cpp-3.19.1-${sha256}.tgz`;
    asset = {
      browser_download_url: `https://github.com/example/openclaw/releases/download/${tag}/${name}`,
      digest: `sha256:${sha256}`,
      name,
      size: bytes.length,
      state: "uploaded",
    };
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  afterAll(() => {
    if (root) {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  function resolve(runtimeUrl = asset.browser_download_url) {
    return resolveLlamaCppNpmRuntimeUrl({ repoRoot: root, archive, runtimeUrl });
  }

  function release(overrides: Record<string, unknown> = {}) {
    return Response.json({
      tag_name: tag,
      immutable: true,
      draft: false,
      assets: [asset],
      ...overrides,
    });
  }

  it("accepts the exact asset of a published immutable release", async () => {
    const fetch = mockFetch()
      .mockResolvedValueOnce(release())
      .mockResolvedValueOnce(new Response(Uint8Array.from(bytes)));

    await expect(resolve()).resolves.toBe(asset.browser_download_url);
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(fetch).toHaveBeenNthCalledWith(
      1,
      releaseApi,
      expect.objectContaining({ redirect: "error" }),
    );
    expect(fetch).toHaveBeenNthCalledWith(
      2,
      new URL(asset.browser_download_url),
      expect.objectContaining({ redirect: "manual" }),
    );
  });

  it.each(["foreign host", "non-release URL"])("rejects %s before fetching", async (variant) => {
    const url = new URL(asset.browser_download_url);
    if (variant === "foreign host") {
      url.hostname = "example.invalid";
    } else {
      url.pathname = `/downloads/${asset.name}`;
    }
    const fetch = mockFetch();

    await expect(resolve(url.href)).rejects.toThrow("public immutable GitHub Release");
    expect(fetch).not.toHaveBeenCalled();
  });

  it.each([{ immutable: false }, { immutable: undefined }, { draft: true }, { tag_name: "other" }])(
    "refuses release without matching proof: %j",
    async (overrides) => {
      const fetch = mockFetch().mockResolvedValueOnce(release(overrides));

      await expect(resolve()).rejects.toThrow("published immutable GitHub Release");
      expect(fetch).toHaveBeenCalledTimes(1);
    },
  );

  it.each([
    { browser_download_url: "https://github.com/example/other/releases/download/v1/asset.tgz" },
    { digest: "sha256:different" },
    { size: 0 },
    { state: "new" },
  ])("refuses asset without matching metadata: %j", async (overrides) => {
    const fetch = mockFetch().mockResolvedValueOnce(
      release({ assets: [{ ...asset, ...overrides }] }),
    );

    await expect(resolve()).rejects.toThrow("asset metadata does not match the local archive");
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("fails closed when the metadata API is unavailable", async () => {
    const fetch = mockFetch().mockResolvedValueOnce(new Response(null, { status: 503 }));

    await expect(resolve()).rejects.toThrow("HTTP 503");
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("compares the hosted bytes even with matching immutable release metadata", async () => {
    mockFetch()
      .mockResolvedValueOnce(release())
      .mockResolvedValueOnce(new Response(new Uint8Array(bytes.length)));

    await expect(resolve()).rejects.toThrow("archive differs from the local artifact");
  });
});
