// Test helper for simulating symlink rebind races around filesystem reads.
import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { vi } from "vitest";

/** Repoints a symlink or junction to a new target for realpath race tests. */
export async function createRebindableDirectoryAlias(params: {
  aliasPath: string;
  targetPath: string;
}): Promise<void> {
  const aliasPath = path.resolve(params.aliasPath);
  const targetPath = path.resolve(params.targetPath);
  await fs.rm(aliasPath, { recursive: true, force: true });
  await fs.symlink(targetPath, aliasPath, process.platform === "win32" ? "junction" : undefined);
}

export async function withRealpathSymlinkRebindRace<T>(params: {
  shouldFlip: (realpathInput: string) => boolean;
  symlinkPath: string;
  symlinkTarget: string;
  timing?: "before-realpath" | "after-realpath";
  run: () => Promise<T>;
}): Promise<T> {
  const realRealpath = fs.realpath.bind(fs);
  let flipped = false;
  // Flip exactly once around realpath so tests can model TOCTOU behavior deterministically.
  const realpathSpy = vi
    .spyOn(fs, "realpath")
    .mockImplementation(async (...args: Parameters<typeof fs.realpath>) => {
      const filePath = String(args[0]);
      if (!flipped && params.shouldFlip(filePath)) {
        flipped = true;
        if (params.timing !== "after-realpath") {
          await createRebindableDirectoryAlias({
            aliasPath: params.symlinkPath,
            targetPath: params.symlinkTarget,
          });
          return await realRealpath(...args);
        }
        const resolved = await realRealpath(...args);
        await createRebindableDirectoryAlias({
          aliasPath: params.symlinkPath,
          targetPath: params.symlinkTarget,
        });
        return resolved;
      }
      return await realRealpath(...args);
    });
  try {
    return await params.run();
  } finally {
    realpathSpy.mockRestore();
  }
}

/** Exercise fs-safe's synchronous Node resolver without changing async realpath fixtures. */
export async function withNativeRealpathSymlinkRebind(params: {
  symlinkPath: string;
  symlinkTarget: string;
  afterResolvingChild?: string;
  run: () => Promise<void>;
}): Promise<void> {
  const { symlinkPath, symlinkTarget, afterResolvingChild } = params;
  const native = fsSync.realpathSync.native;
  // The temp root itself may be aliased (e.g. /var on macOS).
  const alias = path.join(native(path.dirname(symlinkPath)), path.basename(symlinkPath));
  const triggers = new Set(
    [alias, symlinkPath].map((dir) =>
      afterResolvingChild ? path.join(dir, afterResolvingChild) : dir,
    ),
  );
  let flipped = false;
  const spy = vi.spyOn(fsSync.realpathSync, "native").mockImplementation((...args) => {
    if (flipped || !triggers.has(String(args[0]))) {
      return native(...args);
    }
    const prior = afterResolvingChild ? native(...args) : undefined;
    fsSync.readlinkSync(symlinkPath); // Only replace a test symlink.
    fsSync.unlinkSync(symlinkPath);
    fsSync.symlinkSync(symlinkTarget, symlinkPath);
    flipped = true;
    return prior ?? native(...args);
  });
  try {
    await params.run();
  } finally {
    spy.mockRestore();
  }
  if (!flipped || (await fs.readlink(symlinkPath)) !== symlinkTarget) {
    throw new Error("Expected the test directory alias to be rebound during path resolution");
  }
}
