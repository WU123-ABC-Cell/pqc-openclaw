// Builds and verifies the portable node-llama-cpp dependency used in npm plugin packages.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import YAML from "yaml";
import { resolveNpmRunner } from "../npm-runner.mjs";

const cmakeVersion = "8.0.0";
const cmakeName = `cmake-js@${cmakeVersion}`;
const cmakePackagedVersion = `${cmakeVersion}-pqc-test.1`;
const cmakePatch = `patches/${cmakeName}.patch`;
const gitParser = "@simple-git/argv-parser";

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function writeJson(file, value) {
  fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);
}

function run(command, args, cwd, options = {}) {
  return execFileSync(command, args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"],
    ...options,
  });
}

function npm(args, cwd) {
  const invocation = resolveNpmRunner({ npmArgs: args });
  return run(invocation.command, invocation.args, cwd, {
    env: invocation.env ?? process.env,
    windowsVerbatimArguments: invocation.windowsVerbatimArguments,
  });
}

function readVersions(repoRoot) {
  const lock = YAML.parse(fs.readFileSync(path.join(repoRoot, "pnpm-lock.yaml"), "utf8"));
  const { version: llamaVersion } =
    lock.importers["extensions/llama-cpp"].optionalDependencies["node-llama-cpp"];
  const llama = llamaVersion.split("(")[0];
  const tar = lock.overrides[`${cmakeName}>tar`];
  const git = lock.overrides["simple-git"];
  const parserVersions = new Set(
    Object.entries(lock.snapshots)
      .filter(([key]) => key === `simple-git@${git}` || key.startsWith(`simple-git@${git}(`))
      .map(([, snapshot]) => snapshot.dependencies?.[gitParser]),
  );
  const [parser] = parserVersions;
  if (!tar || !git || !parser || parserVersions.size !== 1) {
    throw new Error("The llama-cpp runtime requires exact tar, simple-git and parser lock entries");
  }
  const patch = fs.readFileSync(path.join(repoRoot, cmakePatch));
  if (createHash("sha256").update(patch).digest("hex") !== lock.patchedDependencies?.[cmakeName]) {
    throw new Error("The CMake.js patch must match the frozen workspace lock");
  }
  const integrities = Object.fromEntries(
    Object.entries({
      "node-llama-cpp": llama,
      "cmake-js": cmakeVersion,
      tar,
      "simple-git": git,
      [gitParser]: parser,
    }).map(([name, version]) => {
      const integrity = lock.packages[`${name}@${version}`]?.resolution?.integrity;
      if (!integrity?.startsWith("sha512-")) {
        throw new Error(`Missing locked integrity for ${name}@${version}`);
      }
      return [name, integrity];
    }),
  );
  return { llama, tar, git, parser, integrities };
}

function tarManifest(file, entry) {
  return JSON.parse(run("tar", ["-xOf", file, `package/${entry}`], path.dirname(file)));
}

function checkArchive(file, versions) {
  const wrapper = tarManifest(file, "package.json");
  const expected = {
    "node_modules/cmake-js/package.json": cmakePackagedVersion,
    "node_modules/cmake-js/node_modules/tar/package.json": versions.tar,
    "node_modules/simple-git/package.json": versions.git,
    [`node_modules/simple-git/node_modules/${gitParser}/package.json`]: versions.parser,
  };
  if (
    wrapper.name !== "node-llama-cpp" ||
    wrapper.version !== versions.llama ||
    wrapper.dependencies?.["cmake-js"] !== cmakePackagedVersion ||
    wrapper.dependencies?.["simple-git"] !== versions.git ||
    wrapper.bundledDependencies?.join(",") !== "cmake-js,simple-git"
  ) {
    throw new Error("Unexpected node-llama-cpp archive manifest");
  }
  for (const [entry, version] of Object.entries(expected)) {
    if (tarManifest(file, entry).version !== version) {
      throw new Error(`Unexpected version in runtime archive member ${entry}`);
    }
  }
}

function stageRuntime(repoRoot, directory, versions) {
  const original = JSON.parse(
    npm(["pack", `node-llama-cpp@${versions.llama}`, "--json", "--ignore-scripts"], directory),
  )[0];
  const archive = path.join(directory, path.basename(original.filename));
  const integrity =
    "sha512-" + createHash("sha512").update(fs.readFileSync(archive)).digest("base64");
  if (integrity !== versions.integrities["node-llama-cpp"]) {
    throw new Error("The upstream node-llama-cpp archive differs from the workspace lock");
  }

  const wrapper = path.join(directory, "wrapper");
  fs.mkdirSync(wrapper);
  run("tar", ["-xzf", archive, "-C", wrapper, "--strip-components=1"], directory);
  const manifestPath = path.join(wrapper, "package.json");
  const manifest = readJson(manifestPath);

  const dependencies = path.join(directory, "dependencies");
  fs.mkdirSync(dependencies);
  writeJson(path.join(dependencies, "package.json"), {
    private: true,
    dependencies: { "cmake-js": cmakeVersion, "simple-git": versions.git },
    overrides: {
      [cmakeName]: { tar: versions.tar },
      [`simple-git@${versions.git}`]: { [gitParser]: versions.parser },
    },
  });
  npm(
    [
      "install",
      "--install-strategy=nested",
      "--omit=dev",
      "--omit=optional",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      "--package-lock=true",
    ],
    dependencies,
  );
  const installed = readJson(path.join(dependencies, "package-lock.json")).packages;
  for (const [name, wanted] of Object.entries(versions.integrities)) {
    if (name === "node-llama-cpp") {
      continue;
    }
    const matches = Object.entries(installed).filter(
      ([entry]) => entry.endsWith(`/node_modules/${name}`) || entry === `node_modules/${name}`,
    );
    if (matches.length !== 1 || matches[0][1].integrity !== wanted) {
      throw new Error(`The staged ${name} package differs from the workspace lock`);
    }
  }
  fs.renameSync(path.join(dependencies, "node_modules"), path.join(wrapper, "node_modules"));
  const cmake = path.join(wrapper, "node_modules", "cmake-js");
  const patchOptions = {
    env: { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(cmake) },
  };
  run("git", ["apply", "--check", path.join(repoRoot, cmakePatch)], cmake, patchOptions);
  run("git", ["apply", path.join(repoRoot, cmakePatch)], cmake, patchOptions);
  const cmakePath = path.join(cmake, "package.json");
  const cmakeManifest = readJson(cmakePath);
  cmakeManifest.version = cmakePackagedVersion;
  cmakeManifest.dependencies.tar = versions.tar;
  writeJson(cmakePath, cmakeManifest);

  manifest.dependencies["cmake-js"] = cmakePackagedVersion;
  manifest.dependencies["simple-git"] = versions.git;
  manifest.bundledDependencies = ["cmake-js", "simple-git"];
  writeJson(manifestPath, manifest);

  const result = JSON.parse(
    npm(["pack", "--ignore-scripts", "--json", "--pack-destination", wrapper], wrapper),
  )[0];
  return path.join(wrapper, path.basename(result.filename));
}

function artifactName(version, hash) {
  return `node-llama-cpp-${version}-${hash}.tgz`;
}

function prepare(repoRoot, outputDirectory) {
  const versions = readVersions(repoRoot);
  fs.mkdirSync(outputDirectory, { recursive: true });
  const staging = fs.mkdtempSync(path.join(os.tmpdir(), "openclaw-llama-cpp-runtime-"));
  try {
    const archive = stageRuntime(repoRoot, staging, versions);
    checkArchive(archive, versions);
    const sha256 = createHash("sha256").update(fs.readFileSync(archive)).digest("hex");
    const output = path.join(outputDirectory, artifactName(versions.llama, sha256));
    const transferDirectory = fs.mkdtempSync(path.join(outputDirectory, ".llama-cpp-runtime-"));
    try {
      const temporaryOutput = path.join(transferDirectory, path.basename(output));
      fs.copyFileSync(archive, temporaryOutput);
      try {
        fs.linkSync(temporaryOutput, output);
      } catch (error) {
        if (
          error?.code !== "EEXIST" ||
          createHash("sha256").update(fs.readFileSync(output)).digest("hex") !== sha256
        ) {
          throw error;
        }
      }
    } finally {
      fs.rmSync(transferDirectory, { recursive: true, force: true });
    }
    return { path: output, sha256 };
  } finally {
    fs.rmSync(staging, { recursive: true, force: true });
  }
}

function requireHttps(url) {
  if (url.protocol !== "https:" || url.username || url.password) {
    throw new Error("The llama-cpp runtime archive must use HTTPS without embedded credentials");
  }
}

async function verifyImmutableGithubReleaseAsset(url, expectedName, expectedHash, expectedSize) {
  const releasePath = /^\/([a-z0-9-]+)\/([a-z0-9_.-]+)\/releases\/download\/([^/]+)\/([^/]+)$/i;
  const match = releasePath.exec(url.pathname);
  if (
    url.origin !== "https://github.com" ||
    url.search ||
    url.hash ||
    !match ||
    match[4] !== expectedName
  ) {
    throw new Error("Use the SHA-256-named asset URL from a public immutable GitHub Release");
  }

  const [, owner, repo, encodedTag] = match;
  const tag = decodeURIComponent(encodedTag);
  const api = `https://api.github.com/repos/${owner}/${repo}/releases/tags/${encodeURIComponent(tag)}`;
  const response = await fetch(api, {
    headers: { Accept: "application/vnd.github+json" },
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
  });
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error(`Unable to verify the GitHub runtime release (HTTP ${response.status})`);
  }

  const release = await response.json();
  if (release?.immutable !== true || release.draft !== false || release.tag_name !== tag) {
    throw new Error("The llama-cpp runtime requires a published immutable GitHub Release");
  }
  if (
    !Array.isArray(release.assets) ||
    !release.assets.some(
      (asset) =>
        asset?.state === "uploaded" &&
        asset.name === expectedName &&
        asset.browser_download_url === url.href &&
        asset.size === expectedSize &&
        asset.digest === `sha256:${expectedHash}`,
    )
  ) {
    throw new Error("GitHub runtime release asset metadata does not match the local archive");
  }
}

async function verifyHostedArchive(url, expectedHash, expectedSize) {
  const signal = AbortSignal.timeout(90_000);
  let current = url;
  for (let redirects = 0; redirects <= 5; redirects++) {
    requireHttps(current);
    const response = await fetch(current, { redirect: "manual", signal });
    const location = response.headers.get("location");
    if (response.status >= 300 && response.status < 400 && location) {
      await response.body?.cancel();
      current = new URL(location, current);
      continue;
    }
    if (!response.ok || !response.body) {
      await response.body?.cancel();
      throw new Error(`Unable to verify hosted llama-cpp archive (HTTP ${response.status})`);
    }
    const sha256 = createHash("sha256");
    let length = 0;
    for await (const chunk of response.body) {
      length += chunk.byteLength;
      if (length > expectedSize) {
        throw new Error("Hosted llama-cpp archive exceeded the size of the local artifact");
      }
      sha256.update(chunk);
    }
    if (length !== expectedSize || sha256.digest("hex") !== expectedHash) {
      throw new Error("Hosted llama-cpp archive differs from the local artifact");
    }
    return;
  }
  throw new Error("Hosted llama-cpp archive follows too many redirects");
}

export async function resolveLlamaCppNpmRuntimeUrl({ repoRoot, archive, runtimeUrl }) {
  if (!archive || !runtimeUrl) {
    throw new Error(
      "Set OPENCLAW_LLAMA_CPP_NPM_RUNTIME_ARCHIVE and OPENCLAW_LLAMA_CPP_NPM_RUNTIME_URL before packing llama-cpp",
    );
  }
  const versions = readVersions(repoRoot);
  const file = path.resolve(archive);
  const url = new URL(runtimeUrl);
  requireHttps(url);
  const bytes = fs.readFileSync(file);
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  await verifyImmutableGithubReleaseAsset(
    url,
    artifactName(versions.llama, sha256),
    sha256,
    bytes.length,
  );
  checkArchive(file, versions);
  await verifyHostedArchive(url, sha256, bytes.length);
  return url.href;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  try {
    if (process.argv.length !== 3) {
      throw new Error("Usage: node scripts/lib/llama-cpp-npm-artifact.mjs <output-dir>");
    }
    console.log(JSON.stringify(prepare(process.cwd(), path.resolve(process.argv[2]))));
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
