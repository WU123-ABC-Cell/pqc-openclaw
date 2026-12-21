// Installs package directories under canonical plugin roots.
import fs from "node:fs/promises";
import path from "node:path";
import { isRecord as isObjectRecord } from "@openclaw/normalization-core/record-coerce";
import { runCommandWithTimeout, type SpawnResult } from "../process/exec.js";
import { isolatedPublisher, npmLock } from "./entry-scope.js";
import { sameFileIdentity, type FileIdentityStat } from "./fs-safe-advanced.js";
import { pathExists } from "./fs-safe.js";
import { assertCanonicalPathWithinBase } from "./install-safe-path.js";
import { groupPrefix } from "./isolated-supervisor.js";
import { tryReadJson, writeJson } from "./json-files.js";
import { movePathWithCopyFallback } from "./replace-file.js";
import { createSafeNpmInstallArgs, createSafeNpmInstallEnv } from "./safe-package-install.js";

type InstallSourceHardlinks = "package-manager" | "reject";

const DEFAULT_INSTALL_SOURCE_HARDLINKS: InstallSourceHardlinks = "reject";
const INSTALL_BASE_CHANGED_ERROR_MESSAGE = "install base directory changed during install";
const INSTALL_BASE_CHANGED_ABORT_WARNING =
  "Install base directory changed during install; aborting staged publish.";
const INSTALL_BASE_CHANGED_BACKUP_WARNING =
  "Install base directory changed before backup cleanup; leaving backup in place.";
const STAGED_NPM_PROJECT_CONFIG_NAME = ".npmrc";
const STAGED_NPM_PROJECT_CONFIG_PREFIX = ".openclaw-install-hidden-npmrc-";

type HiddenProjectConfigFile = {
  hiddenDir: string;
  originalPath: string;
  hiddenPath: string;
} | null;

async function sanitizeManifestForNpmInstall(targetDir: string): Promise<void> {
  const manifestPath = path.join(targetDir, "package.json");
  const parsed = await tryReadJson<unknown>(manifestPath);
  if (!isObjectRecord(parsed)) {
    return;
  }
  const manifest = parsed;

  const devDependencies = manifest.devDependencies;
  if (!isObjectRecord(devDependencies)) {
    return;
  }

  const filteredEntries = Object.entries(devDependencies).filter(([, rawSpec]) => {
    const spec = typeof rawSpec === "string" ? rawSpec.trim() : "";
    return !spec.startsWith("workspace:");
  });
  if (filteredEntries.length === Object.keys(devDependencies).length) {
    return;
  }

  if (filteredEntries.length === 0) {
    delete manifest.devDependencies;
  } else {
    manifest.devDependencies = Object.fromEntries(filteredEntries);
  }
  await writeJson(manifestPath, manifest, { trailingNewline: true });
}

function formatNpmDependencyInstallFailure(result: SpawnResult): string {
  const detail = result.stderr.trim() || result.stdout.trim();
  if (detail) {
    return detail;
  }
  if (result.code !== null) {
    return `exit code ${result.code} (no output from npm)`;
  }
  if (result.signal) {
    return `signal ${result.signal} (no output from npm)`;
  }
  return `termination ${result.termination} (no output from npm)`;
}

async function hideProjectNpmConfigForInstall(targetDir: string): Promise<HiddenProjectConfigFile> {
  const originalPath = path.join(targetDir, STAGED_NPM_PROJECT_CONFIG_NAME);
  let hiddenDir = "";
  try {
    hiddenDir = await fs.mkdtemp(path.join(targetDir, STAGED_NPM_PROJECT_CONFIG_PREFIX));
    const hiddenPath = path.join(hiddenDir, STAGED_NPM_PROJECT_CONFIG_NAME);
    await fs.rename(originalPath, hiddenPath);
    return { hiddenDir, originalPath, hiddenPath };
  } catch (error) {
    if (hiddenDir) {
      await fs.rm(hiddenDir, { recursive: true, force: true }).catch(() => undefined);
    }
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return null;
    }
    throw error;
  }
}

async function restoreProjectNpmConfigAfterInstall(
  hiddenConfig: HiddenProjectConfigFile,
): Promise<void> {
  if (!hiddenConfig) {
    return;
  }
  await fs.rename(hiddenConfig.hiddenPath, hiddenConfig.originalPath);
  await fs.rm(hiddenConfig.hiddenDir, { recursive: true, force: true });
}

async function assertInstallBoundaryPaths(params: {
  installBaseDir: string;
  candidatePaths: string[];
}): Promise<void> {
  for (const candidatePath of params.candidatePaths) {
    await assertCanonicalPathWithinBase({
      baseDir: params.installBaseDir,
      candidatePath,
      boundaryLabel: "install directory",
    });
  }
}

function isRelativePathInsideBase(relativePath: string): boolean {
  return (
    Boolean(relativePath) && relativePath !== ".." && !relativePath.startsWith(`..${path.sep}`)
  );
}

class InstallBaseChangedError extends Error {
  constructor(cause?: unknown) {
    super(INSTALL_BASE_CHANGED_ERROR_MESSAGE, { cause });
  }
}

type InstallBaseSnapshot = {
  realPath: string;
  identity: FileIdentityStat;
};

function resolveMoveSourceHardlinks(policy: InstallSourceHardlinks): "allow" | "reject" {
  return policy === "package-manager" ? "allow" : "reject";
}

async function readCanonicalInstallBaseIdentity(realPath: string): Promise<FileIdentityStat> {
  const stat = await fs.lstat(realPath, { bigint: true }).catch((cause: unknown) => {
    throw new InstallBaseChangedError(cause);
  });
  if (!stat.isDirectory()) {
    throw new InstallBaseChangedError();
  }
  return stat;
}

async function assertCanonicalInstallBaseStable(expected: InstallBaseSnapshot): Promise<void> {
  const identity = await readCanonicalInstallBaseIdentity(expected.realPath);
  if (!sameFileIdentity(expected.identity, identity)) {
    throw new InstallBaseChangedError();
  }
}

async function assertInstallBaseStable(
  installBaseDir: string,
  expected: InstallBaseSnapshot,
): Promise<void> {
  const currentRealPath = await fs.realpath(installBaseDir).catch((cause: unknown) => {
    throw new InstallBaseChangedError(cause);
  });
  if (currentRealPath !== expected.realPath) {
    throw new InstallBaseChangedError();
  }
  // Verify the directory we will mutate after resolving the configured path.
  const configuredBase = await fs.stat(installBaseDir, { bigint: true }).catch((cause: unknown) => {
    throw new InstallBaseChangedError(cause);
  });
  if (!configuredBase.isDirectory() || !sameFileIdentity(expected.identity, configuredBase)) {
    throw new InstallBaseChangedError();
  }
  await assertCanonicalInstallBaseStable(expected);
}

async function cleanupInstallTempDir(dirPath: string | null): Promise<void> {
  if (!dirPath) {
    return;
  }
  await fs.rm(dirPath, { recursive: true, force: true }).catch(() => undefined);
}

async function resolveInstallPublishTarget(params: {
  installBaseDir: string;
  targetDir: string;
}): Promise<{ installBaseRealPath: string; canonicalTargetDir: string }> {
  const installBaseResolved = path.resolve(params.installBaseDir);
  const targetResolved = path.resolve(params.targetDir);
  const targetRelativePath = path.relative(installBaseResolved, targetResolved);
  if (!isRelativePathInsideBase(targetRelativePath)) {
    throw new Error("invalid install target path");
  }
  const installBaseRealPath = await fs.realpath(params.installBaseDir);
  return {
    installBaseRealPath,
    canonicalTargetDir: path.join(installBaseRealPath, targetRelativePath),
  };
}

/**
 * Publishes a package directory into an install target via a staged copy.
 * Update mode backs up the existing target, runs optional validation hooks,
 * and rolls back when copy, dependency install, or validation fails.
 */
export async function installPackageDir(params: {
  sourceDir: string;
  targetDir: string;
  mode: "install" | "update";
  timeoutMs: number;
  logger?: { info?: (message: string) => void; warn?: (message: string) => void };
  copyErrorPrefix: string;
  hasDeps: boolean;
  sourceHardlinks?: InstallSourceHardlinks;
  depsLogMessage: string;
  afterCopy?: (installedDir: string) => void | Promise<void>;
  afterInstall?: (
    installedDir: string,
  ) => Promise<{ ok: true } | { ok: false; error: string; code?: string }>;
}): Promise<{ ok: true } | { ok: false; error: string; code?: string }> {
  params.logger?.info?.(`Installing to ${params.targetDir}…`);
  const installBaseDir = path.dirname(params.targetDir);
  let installBase: InstallBaseSnapshot;
  try {
    await fs.mkdir(installBaseDir, { recursive: true });
    const realPath = await fs.realpath(installBaseDir);
    installBase = { realPath, identity: await readCanonicalInstallBaseIdentity(realPath) };
    await assertInstallBoundaryPaths({
      installBaseDir,
      candidatePaths: [params.targetDir],
    });
  } catch (err) {
    return { ok: false, error: `${params.copyErrorPrefix}: ${String(err)}` };
  }
  let installBaseRealPath: string;
  let canonicalTargetDir: string;
  try {
    ({ installBaseRealPath, canonicalTargetDir } = await resolveInstallPublishTarget({
      installBaseDir,
      targetDir: params.targetDir,
    }));
    if (installBaseRealPath !== installBase.realPath) {
      throw new InstallBaseChangedError();
    }
  } catch (err) {
    if (err instanceof InstallBaseChangedError) {
      params.logger?.warn?.(INSTALL_BASE_CHANGED_ABORT_WARNING);
    }
    return { ok: false, error: `${params.copyErrorPrefix}: ${String(err)}` };
  }

  // Scoped dependency installs require the root lock and supervised npm completion.
  const experiment =
    process.platform === "linux" && process.arch === "x64"
      ? isolatedPublisher.getStore()
      : undefined;
  const lease = experiment && params.hasDeps ? npmLock.getStore() : undefined;
  if (experiment && params.hasDeps) {
    try {
      if (
        !lease ||
        lease.root !== installBaseRealPath ||
        !Number.isSafeInteger(lease.fd) ||
        lease.fd < 3 ||
        lease.fd > 255
      ) {
        throw new Error("unavailable dependency lock");
      }
      lease.confirm(lease.fd);
    } catch {
      return { ok: false, error: "dependency lock unavailable" };
    }
  }
  async function preparePackage(
    stageDir: string,
  ): Promise<{ ok: true } | { ok: false; error: string; code?: string; cause?: unknown }> {
    const failed = (error: string, cause: unknown) => ({ ok: false as const, error, cause });
    try {
      await params.afterCopy?.(stageDir);
    } catch (err) {
      return failed(`post-copy validation failed: ${String(err)}`, err);
    }

    if (params.hasDeps) {
      try {
        await sanitizeManifestForNpmInstall(stageDir);
        const hiddenProjectNpmConfig = await hideProjectNpmConfigForInstall(stageDir);
        params.logger?.info?.(params.depsLogMessage);
        let unresolved = false;
        let completed = false;
        const npmRes = await (async () => {
          try {
            lease?.confirm(lease.fd);
            const outcome = await runCommandWithTimeout(
              // Plugins install into isolated directories, so omitting peer deps can strip
              // runtime requirements that npm would otherwise materialize for the package.
              // Verified on Blacksmith Ubuntu/Node 24/npm 11: `--silent` can make npm fail
              // with empty stdout/stderr for bad specs like `workspace:^`; `--loglevel=error`
              // stays quiet on success while preserving the actionable npm failure text.
              [
                ...(lease ? groupPrefix(lease.fd) : []),
                "npm",
                ...createSafeNpmInstallArgs({ omitDev: true, loglevel: "error" }),
              ],
              {
                timeoutMs: Math.max(params.timeoutMs, 300_000),
                cwd: stageDir,
                ...(lease ? { isolatedNpmDescriptor: lease.fd } : {}),
                env: createSafeNpmInstallEnv(process.env, { npmConfigCwd: stageDir }),
              },
            );
            completed = outcome.code === 0;
            return outcome;
          } finally {
            if (lease) {
              const records = path.join(path.dirname(lease.root), "records");
              const hasRecord = async (name: string) => {
                try {
                  await fs.lstat(path.join(records, name));
                  return true;
                } catch (error) {
                  if (isObjectRecord(error) && error.code === "ENOENT") {
                    return false;
                  }
                  throw error;
                }
              };
              unresolved =
                (await hasRecord(".dependency-running")) ||
                (await hasRecord(`.dependency-failed-${path.basename(canonicalTargetDir)}`)) ||
                !completed ||
                !(await hasRecord(`.dependency-ready-${path.basename(canonicalTargetDir)}`));
            }
            // Never mutate staged configuration if supervision ended without a reliable result.
            if (!unresolved) {
              await restoreProjectNpmConfigAfterInstall(hiddenProjectNpmConfig);
            }
          }
        })();
        if (unresolved && npmRes.code === 0) {
          return failed("npm install failed: dependency group unresolved", undefined);
        }
        if (npmRes.code !== 0) {
          return failed(
            `npm install failed: ${formatNpmDependencyInstallFailure(npmRes)}`,
            undefined,
          );
        }
      } catch (error) {
        return failed(`npm install failed: ${String(error)}`, error);
      }
    }

    if (params.afterInstall) {
      try {
        const postInstallResult = await params.afterInstall(stageDir);
        if (!postInstallResult.ok) {
          return postInstallResult;
        }
      } catch (err) {
        return failed(`post-install validation failed: ${String(err)}`, err);
      }
    }

    return { ok: true };
  }

  if (experiment) {
    try {
      await assertInstallBaseStable(installBaseDir, installBase);
    } catch {
      params.logger?.warn?.(INSTALL_BASE_CHANGED_ABORT_WARNING);
      return { ok: false, error: INSTALL_BASE_CHANGED_ERROR_MESSAGE };
    }
    return experiment({
      root: installBaseRealPath,
      expectedRoot: installBase.identity,
      targetName: path.basename(canonicalTargetDir),
      mode: params.mode,
      source: params.sourceDir,
      sourceHardlinks: params.sourceHardlinks ?? DEFAULT_INSTALL_SOURCE_HARDLINKS,
      hasDeps: params.hasDeps,
      warn: (message) => params.logger?.warn?.(message),
      preparePackage: async (input) => {
        const result = await preparePackage(input);
        await assertInstallBaseStable(installBaseDir, installBase);
        return result;
      },
    });
  }

  let stageDir: string | null = null;
  let backupDir: string | null = null;
  const sourceHardlinks = resolveMoveSourceHardlinks(
    params.sourceHardlinks ?? DEFAULT_INSTALL_SOURCE_HARDLINKS,
  );
  const fail = async (error: string, cause?: unknown) => {
    try {
      if (cause instanceof InstallBaseChangedError) {
        throw cause;
      }
      if (stageDir || backupDir) {
        await assertInstallBaseStable(installBaseDir, installBase);
      }
    } catch {
      params.logger?.warn?.(INSTALL_BASE_CHANGED_ABORT_WARNING);
      return { ok: false as const, error };
    }
    await restoreBackup();
    if (stageDir) {
      await cleanupInstallTempDir(stageDir);
      stageDir = null;
    }
    return { ok: false as const, error };
  };
  const failWithCode = async (paramsLocal: { error: string; code?: string }, cause?: unknown) => {
    const failed = await fail(paramsLocal.error, cause);
    return paramsLocal.code ? { ...failed, code: paramsLocal.code } : failed;
  };
  const restoreBackup = async () => {
    if (!backupDir) {
      return;
    }
    await movePathWithCopyFallback({
      from: backupDir,
      sourceHardlinks,
      to: canonicalTargetDir,
    }).catch(() => undefined);
    backupDir = null;
  };

  try {
    await assertInstallBoundaryPaths({
      installBaseDir: installBaseRealPath,
      candidatePaths: [canonicalTargetDir],
    });
    await assertCanonicalInstallBaseStable(installBase);
    stageDir = await fs.mkdtemp(path.join(installBaseRealPath, ".openclaw-install-stage-"));
    await fs.cp(params.sourceDir, stageDir, {
      recursive: true,
      // Keep relative symlinks relative to the staged copy. Node's default
      // rewrites them toward the source tree, which makes valid vendored
      // package links look like install-root escapes during post-copy scans.
      verbatimSymlinks: true,
    });
  } catch (err) {
    return await fail(`${params.copyErrorPrefix}: ${String(err)}`, err);
  }

  const preparation = await preparePackage(stageDir);
  if (!preparation.ok) {
    return await failWithCode(preparation, preparation.cause);
  }

  if (params.mode === "update" && (await pathExists(canonicalTargetDir))) {
    const backupRoot = path.join(installBaseRealPath, ".openclaw-install-backups");
    backupDir = path.join(backupRoot, `${path.basename(canonicalTargetDir)}-${Date.now()}`);
    try {
      await assertCanonicalInstallBaseStable(installBase);
      await fs.mkdir(backupRoot, { recursive: true });
      await assertInstallBoundaryPaths({
        installBaseDir: installBaseRealPath,
        candidatePaths: [backupDir],
      });
      await assertInstallBaseStable(installBaseDir, installBase);
      await movePathWithCopyFallback({
        from: canonicalTargetDir,
        sourceHardlinks,
        to: backupDir,
      });
    } catch (err) {
      return await fail(`${params.copyErrorPrefix}: ${String(err)}`, err);
    }
  }

  try {
    await assertInstallBaseStable(installBaseDir, installBase);
    await movePathWithCopyFallback({
      from: stageDir,
      sourceHardlinks,
      to: canonicalTargetDir,
    });
    stageDir = null;
  } catch (err) {
    return await fail(`${params.copyErrorPrefix}: ${String(err)}`, err);
  }

  if (backupDir) {
    try {
      await assertInstallBaseStable(installBaseDir, installBase);
    } catch (err) {
      if (err instanceof InstallBaseChangedError) {
        params.logger?.warn?.(INSTALL_BASE_CHANGED_BACKUP_WARNING);
      }
      backupDir = null;
    }
  }
  if (backupDir) {
    await fs.rm(backupDir, { recursive: true, force: true }).catch(() => undefined);
  }
  if (stageDir) {
    await cleanupInstallTempDir(stageDir);
  }

  return { ok: true };
}

/**
 * Installs a manifest-backed package directory while deriving whether npm
 * dependencies must be installed and which hardlink policy is safe to use.
 */
export async function installPackageDirWithManifestDeps(params: {
  sourceDir: string;
  targetDir: string;
  mode: "install" | "update";
  timeoutMs: number;
  logger?: { info?: (message: string) => void; warn?: (message: string) => void };
  copyErrorPrefix: string;
  depsLogMessage: string;
  manifestDependencies?: Record<string, unknown>;
  afterCopy?: (installedDir: string) => void | Promise<void>;
  afterInstall?: (
    installedDir: string,
  ) => Promise<{ ok: true } | { ok: false; error: string; code?: string }>;
}): Promise<{ ok: true } | { ok: false; error: string; code?: string }> {
  const hasDeps = Object.keys(params.manifestDependencies ?? {}).length > 0;
  return installPackageDir({
    ...params,
    hasDeps,
    sourceHardlinks: hasDeps ? "package-manager" : "reject",
  });
}
