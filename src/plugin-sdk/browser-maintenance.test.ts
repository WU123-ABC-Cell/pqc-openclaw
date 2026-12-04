/**
 * Tests browser maintenance facade loading and cleanup behavior.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const closeTrackedBrowserTabsForSessionsImpl = vi.hoisted(() => vi.fn());
const canLoadActivatedBundledPluginPublicSurface = vi.hoisted(() => vi.fn());
const tryLoadActivatedBundledPluginPublicSurfaceModuleSync = vi.hoisted(() => vi.fn());
const runExec = vi.hoisted(() => vi.fn());
const realMkdirSync = fs.mkdirSync.bind(fs);
const realMkdtempSync = fs.mkdtempSync.bind(fs);
const realRmSync = fs.rmSync.bind(fs);
const realWriteFileSync = fs.writeFileSync.bind(fs);
const realRealpathSyncNative = fs.realpathSync.native.bind(fs.realpathSync);

vi.mock("./facade-runtime.js", () => ({
  canLoadActivatedBundledPluginPublicSurface,
  tryLoadActivatedBundledPluginPublicSurfaceModuleSync,
}));

vi.mock("../process/exec.js", () => ({
  runExec,
}));

describe("browser maintenance", () => {
  let testRoot = "";
  let homeDir = "";
  let tmpDir = "";

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.resetModules();
    testRoot = realRealpathSyncNative(
      realMkdtempSync(path.join(os.tmpdir(), "openclaw-browser-maintenance-")),
    );
    homeDir = path.join(testRoot, "home", "test");
    tmpDir = path.join(testRoot, "tmp");
    realMkdirSync(path.join(homeDir, ".Trash"), { recursive: true, mode: 0o700 });
    realMkdirSync(tmpDir, { recursive: true, mode: 0o700 });
    closeTrackedBrowserTabsForSessionsImpl.mockReset();
    canLoadActivatedBundledPluginPublicSurface.mockReset();
    tryLoadActivatedBundledPluginPublicSurfaceModuleSync.mockReset();
    runExec.mockReset();
    vi.spyOn(Date, "now").mockReturnValue(123);
    vi.spyOn(os, "homedir").mockReturnValue(homeDir);
    vi.spyOn(os, "tmpdir").mockReturnValue(tmpDir);
    canLoadActivatedBundledPluginPublicSurface.mockReturnValue(true);
    tryLoadActivatedBundledPluginPublicSurfaceModuleSync.mockReturnValue({
      closeTrackedBrowserTabsForSessions: closeTrackedBrowserTabsForSessionsImpl,
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    if (testRoot) {
      realRmSync(testRoot, { recursive: true, force: true });
    }
  });

  function writeTrashTarget(name = "demo"): string {
    const target = path.join(tmpDir, name);
    realWriteFileSync(target, "demo");
    return target;
  }

  it("skips browser cleanup when no session keys are provided", async () => {
    const { closeTrackedBrowserTabsForSessions } = await import("./browser-maintenance.js");

    await expect(closeTrackedBrowserTabsForSessions({ sessionKeys: [] })).resolves.toBe(0);
    expect(tryLoadActivatedBundledPluginPublicSurfaceModuleSync).not.toHaveBeenCalled();
  });

  it("skips browser cleanup when the browser plugin is disabled", async () => {
    canLoadActivatedBundledPluginPublicSurface.mockReturnValue(false);

    const { closeTrackedBrowserTabsForSessions } = await import("./browser-maintenance.js");

    await expect(
      closeTrackedBrowserTabsForSessions({ sessionKeys: ["agent:main:test"] }),
    ).resolves.toBe(0);
    expect(canLoadActivatedBundledPluginPublicSurface).toHaveBeenCalledWith({
      dirName: "browser",
      artifactBasename: "browser-maintenance.js",
    });
    expect(tryLoadActivatedBundledPluginPublicSurfaceModuleSync).not.toHaveBeenCalled();
    expect(closeTrackedBrowserTabsForSessionsImpl).not.toHaveBeenCalled();
  });

  it("rechecks plugin activation before using a cached browser cleanup surface", async () => {
    closeTrackedBrowserTabsForSessionsImpl.mockResolvedValue(2);

    const { closeTrackedBrowserTabsForSessions } = await import("./browser-maintenance.js");

    await expect(
      closeTrackedBrowserTabsForSessions({ sessionKeys: ["agent:main:test"] }),
    ).resolves.toBe(2);
    canLoadActivatedBundledPluginPublicSurface.mockReturnValue(false);
    await expect(
      closeTrackedBrowserTabsForSessions({ sessionKeys: ["agent:main:test"] }),
    ).resolves.toBe(0);

    expect(closeTrackedBrowserTabsForSessionsImpl).toHaveBeenCalledTimes(1);
  });

  it("delegates cleanup through the browser maintenance surface", async () => {
    closeTrackedBrowserTabsForSessionsImpl.mockResolvedValue(2);

    const { closeTrackedBrowserTabsForSessions } = await import("./browser-maintenance.js");

    await expect(
      closeTrackedBrowserTabsForSessions({ sessionKeys: ["agent:main:test"] }),
    ).resolves.toBe(2);
    expect(tryLoadActivatedBundledPluginPublicSurfaceModuleSync).toHaveBeenCalledWith({
      dirName: "browser",
      artifactBasename: "browser-maintenance.js",
    });
    expect(closeTrackedBrowserTabsForSessionsImpl).toHaveBeenCalledWith({
      sessionKeys: ["agent:main:test"],
    });
  });

  function expectMovedFile(moved: string, target: string) {
    expect(path.dirname(path.dirname(moved))).toBe(path.join(homeDir, ".Trash"));
    expect(path.basename(moved)).toBe(path.basename(target));
    expect(fs.readFileSync(moved, "utf8")).toBe("demo");
    expect(fs.existsSync(target)).toBe(false);
  }

  it("moves paths to a reserved user trash container without invoking a PATH-resolved command", async () => {
    const { movePathToTrash } = await import("./browser-maintenance.js");
    const mkdirSync = vi.spyOn(fs, "mkdirSync");
    const mkdtempSync = vi.spyOn(fs, "mkdtempSync");
    const renameSync = vi.spyOn(fs, "renameSync");
    const cpSync = vi.spyOn(fs, "cpSync");
    const rmSync = vi.spyOn(fs, "rmSync");
    const target = writeTrashTarget();

    const moved = await movePathToTrash(target);
    expectMovedFile(moved, target);
    expect(runExec).not.toHaveBeenCalled();
    expect(mkdirSync).toHaveBeenCalledWith(path.join(homeDir, ".Trash"), {
      recursive: true,
      mode: 0o700,
    });
    expect(mkdtempSync).toHaveReturnedWith(path.dirname(moved));
    expect(renameSync).toHaveBeenCalledWith(target, moved);
    expect(cpSync).not.toHaveBeenCalled();
    expect(rmSync).not.toHaveBeenCalled();
  });

  it("uses the resolved trash directory for reserved destinations", async () => {
    const { movePathToTrash } = await import("./browser-maintenance.js");
    const homeAlias = path.join(testRoot, "home-alias");
    fs.symlinkSync(homeDir, homeAlias, process.platform === "win32" ? "junction" : "dir");
    vi.spyOn(os, "homedir").mockReturnValue(homeAlias);
    const mkdtempSync = vi.spyOn(fs, "mkdtempSync");
    const renameSync = vi.spyOn(fs, "renameSync");
    const target = writeTrashTarget();

    const moved = await movePathToTrash(target);
    expectMovedFile(moved, target);
    expect(mkdtempSync).toHaveReturnedWith(path.dirname(moved));
    expect(renameSync).toHaveBeenCalledWith(target, moved);
  });

  it("refuses to trash filesystem roots", async () => {
    const { movePathToTrash } = await import("./browser-maintenance.js");

    await expect(movePathToTrash("/")).rejects.toThrow("Refusing to trash root path");
  });

  it("refuses to trash paths outside allowed roots", async () => {
    const { movePathToTrash } = await import("./browser-maintenance.js");
    const outsideDir = path.join(testRoot, "outside");
    realMkdirSync(outsideDir, { recursive: true });
    const outsidePath = path.join(outsideDir, "openclaw-demo");
    realWriteFileSync(outsidePath, "outside");

    await expect(movePathToTrash(outsidePath)).rejects.toThrow(
      "Refusing to trash path outside allowed roots",
    );
  });

  it("refuses to use a symlinked trash directory", async () => {
    vi.spyOn(fs, "mkdirSync").mockImplementation(() => undefined);
    vi.spyOn(fs, "lstatSync").mockReturnValue({
      isDirectory: () => true,
      isSymbolicLink: () => true,
    } as fs.Stats);

    const { movePathToTrash } = await import("./browser-maintenance.js");

    await expect(movePathToTrash(writeTrashTarget())).rejects.toThrow(
      "Refusing to use non-directory/symlink trash directory",
    );
  });

  it("falls back to copy and remove when rename crosses filesystems", async () => {
    const { movePathToTrash } = await import("./browser-maintenance.js");
    const exdev = Object.assign(new Error("cross-device"), { code: "EXDEV" });
    vi.spyOn(fs, "renameSync").mockImplementationOnce(() => {
      throw exdev;
    });
    const cpSync = vi.spyOn(fs, "cpSync");
    const rmSync = vi.spyOn(fs, "rmSync");
    const target = writeTrashTarget();

    const moved = await movePathToTrash(target);
    expectMovedFile(moved, target);
    expect(cpSync).toHaveBeenCalledWith(target, moved, {
      recursive: true,
      force: false,
      errorOnExist: true,
    });
    expect(rmSync).toHaveBeenCalledWith(target, { recursive: true, force: false });
  });

  it("retries copy fallback when the copy destination is created concurrently", async () => {
    const { movePathToTrash } = await import("./browser-maintenance.js");
    const exdev = Object.assign(new Error("cross-device"), { code: "EXDEV" });
    const copyCollision = Object.assign(new Error("copy exists"), {
      code: "ERR_FS_CP_EEXIST",
    });
    const mkdtempSync = vi.spyOn(fs, "mkdtempSync");
    vi.spyOn(fs, "renameSync").mockImplementation(() => {
      throw exdev;
    });
    const cpSync = vi.spyOn(fs, "cpSync").mockImplementationOnce(() => {
      throw copyCollision;
    });
    const rmSync = vi.spyOn(fs, "rmSync");
    const target = writeTrashTarget();

    const moved = await movePathToTrash(target);
    expectMovedFile(moved, target);
    const firstDestination = String(cpSync.mock.calls[0]?.[1]);
    expect(mkdtempSync).toHaveNthReturnedWith(1, path.dirname(firstDestination));
    expect(mkdtempSync).toHaveBeenCalledTimes(2);
    expect(mkdtempSync.mock.calls[1]).toEqual(mkdtempSync.mock.calls[0]);
    expect(mkdtempSync).toHaveNthReturnedWith(2, path.dirname(moved));
    expect(path.dirname(firstDestination)).not.toBe(path.dirname(moved));
    expect(path.basename(firstDestination)).toBe(path.basename(target));
    const copyOptions = { recursive: true, force: false, errorOnExist: true };
    expect(cpSync).toHaveBeenNthCalledWith(1, target, firstDestination, copyOptions);
    expect(cpSync).toHaveBeenNthCalledWith(2, target, moved, copyOptions);
    expect(rmSync).toHaveBeenCalledTimes(1);
    expect(Date.now).toHaveBeenCalledTimes(1);
  });

  it("retries with the same timestamp when the destination is created concurrently", async () => {
    const { movePathToTrash } = await import("./browser-maintenance.js");
    const collision = Object.assign(new Error("exists"), { code: "EEXIST" });
    const mkdtempSync = vi.spyOn(fs, "mkdtempSync");
    const renameSync = vi.spyOn(fs, "renameSync").mockImplementationOnce(() => {
      throw collision;
    });
    const target = writeTrashTarget();

    const moved = await movePathToTrash(target);
    expectMovedFile(moved, target);
    const firstDestination = String(renameSync.mock.calls[0]?.[1]);
    expect(mkdtempSync).toHaveNthReturnedWith(1, path.dirname(firstDestination));
    expect(mkdtempSync).toHaveBeenCalledTimes(2);
    expect(mkdtempSync.mock.calls[1]).toEqual(mkdtempSync.mock.calls[0]);
    expect(mkdtempSync).toHaveNthReturnedWith(2, path.dirname(moved));
    expect(path.dirname(firstDestination)).not.toBe(path.dirname(moved));
    expect(path.basename(firstDestination)).toBe(path.basename(target));
    expect(renameSync).toHaveBeenNthCalledWith(1, target, firstDestination);
    expect(renameSync).toHaveBeenNthCalledWith(2, target, moved);
    expect(Date.now).toHaveBeenCalledTimes(1);
  });
});
