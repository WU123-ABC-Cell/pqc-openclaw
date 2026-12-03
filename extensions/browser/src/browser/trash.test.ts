// Browser tests cover trash plugin behavior.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const browserUtilsMock = vi.hoisted(() => ({ configDir: "/tmp/openclaw-state" }));
const realMkdirSync = fs.mkdirSync.bind(fs);
const realMkdtempSync = fs.mkdtempSync.bind(fs);
const realRmSync = fs.rmSync.bind(fs);
const realWriteFileSync = fs.writeFileSync.bind(fs);
const realRealpathSyncNative = fs.realpathSync.native.bind(fs.realpathSync);

vi.mock("../utils.js", () => ({
  get CONFIG_DIR() {
    return browserUtilsMock.configDir;
  },
}));

describe("browser trash", () => {
  let testRoot = "";
  let configDir = "";
  let homeDir = "";

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.resetModules();
    testRoot = realRealpathSyncNative(realMkdtempSync(path.join(os.tmpdir(), "openclaw-browser-")));
    configDir = path.join(testRoot, "state");
    homeDir = path.join(testRoot, "home", "test");
    browserUtilsMock.configDir = configDir;
    realMkdirSync(configDir, { recursive: true, mode: 0o700 });
    realMkdirSync(path.join(homeDir, ".Trash"), { recursive: true, mode: 0o700 });
    vi.spyOn(Date, "now").mockReturnValue(123);
    vi.spyOn(os, "homedir").mockReturnValue(homeDir);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    if (testRoot) {
      realRmSync(testRoot, { recursive: true, force: true });
    }
  });

  function writeTrashTarget(name = "demo"): string {
    const browserDir = path.join(configDir, "browser");
    realMkdirSync(browserDir, { recursive: true });
    const target = path.join(browserDir, name);
    realWriteFileSync(target, "demo");
    return target;
  }

  function expectMovedPath(moved: string, target: string, trashDir = path.join(homeDir, ".Trash")) {
    expect(path.dirname(path.dirname(moved))).toBe(trashDir);
    expect(path.basename(moved)).toBe(path.basename(target));
    expect(fs.existsSync(target)).toBe(false);
  }

  it("moves files to a reserved user trash container without copying", async () => {
    const { movePathToTrash } = await import("./trash.js");
    const mkdirSync = vi.spyOn(fs, "mkdirSync");
    const mkdtempSync = vi.spyOn(fs, "mkdtempSync");
    const renameSync = vi.spyOn(fs, "renameSync");
    const cpSync = vi.spyOn(fs, "cpSync");
    const rmSync = vi.spyOn(fs, "rmSync");
    const target = writeTrashTarget();

    const moved = await movePathToTrash(target);
    expectMovedPath(moved, target);
    expect(fs.readFileSync(moved, "utf8")).toBe("demo");
    expect(mkdirSync).toHaveBeenCalledWith(path.join(homeDir, ".Trash"), {
      recursive: true,
      mode: 0o700,
    });
    expect(mkdtempSync).toHaveReturnedWith(path.dirname(moved));
    expect(renameSync).toHaveBeenCalledWith(target, moved);
    expect(cpSync).not.toHaveBeenCalled();
    expect(rmSync).not.toHaveBeenCalled();
  });

  it("allows managed browser data under a configured state directory outside home and temp", async () => {
    const { movePathToTrash } = await import("./trash.js");
    const tempDir = path.join(testRoot, "runtime-temp");
    realMkdirSync(tempDir);
    vi.spyOn(os, "tmpdir").mockReturnValue(tempDir);
    const target = path.join(configDir, "browser", "constructor");
    realMkdirSync(target, { recursive: true });
    realWriteFileSync(path.join(target, "profile.json"), "profile");

    const moved = await movePathToTrash(target);
    expectMovedPath(moved, target);
    expect(fs.readFileSync(path.join(moved, "profile.json"), "utf8")).toBe("profile");
  });

  it("does not authorize other configured-state paths", async () => {
    const { movePathToTrash } = await import("./trash.js");
    const target = path.join(configDir, "credentials", "token.json");
    realMkdirSync(path.dirname(target), { recursive: true });
    realWriteFileSync(target, "secret");

    await expect(movePathToTrash(target)).rejects.toThrow(
      "Refusing to trash path outside allowed roots",
    );
  });

  it("does not grant arbitrary filesystem authority for a root config directory", async () => {
    browserUtilsMock.configDir = path.parse(testRoot).root;
    const { movePathToTrash } = await import("./trash.js");
    const target = path.join(testRoot, "outside-root-browser");
    realWriteFileSync(target, "outside");

    await expect(movePathToTrash(target)).rejects.toThrow(
      "Refusing to trash path outside allowed roots",
    );
  });

  it("rejects browser-subtree symlinks that escape the configured state directory", async () => {
    const { movePathToTrash } = await import("./trash.js");
    const browserDir = path.join(configDir, "browser");
    const outsideDir = path.join(testRoot, "outside-profile");
    realMkdirSync(browserDir, { recursive: true });
    realMkdirSync(outsideDir, { recursive: true });
    const target = path.join(browserDir, "constructor");
    fs.symlinkSync(outsideDir, target, "dir");

    await expect(movePathToTrash(target)).rejects.toThrow(
      "Refusing to trash path outside allowed roots",
    );
  });

  it("uses the resolved trash directory for reserved destinations", async () => {
    const { movePathToTrash } = await import("./trash.js");
    const homeAlias = path.join(testRoot, "home-alias");
    fs.symlinkSync(homeDir, homeAlias, process.platform === "win32" ? "junction" : "dir");
    vi.spyOn(os, "homedir").mockReturnValue(homeAlias);
    const mkdtempSync = vi.spyOn(fs, "mkdtempSync");
    const target = writeTrashTarget();

    const moved = await movePathToTrash(target);
    expectMovedPath(moved, target);
    expect(fs.readFileSync(moved, "utf8")).toBe("demo");
    expect(mkdtempSync).toHaveReturnedWith(path.dirname(moved));
  });

  it("refuses to trash filesystem roots", async () => {
    const { movePathToTrash } = await import("./trash.js");

    await expect(movePathToTrash("/")).rejects.toThrow("Refusing to trash root path");
  });

  it("refuses to trash paths outside allowed roots", async () => {
    const { movePathToTrash } = await import("./trash.js");
    const outsideDir = path.join(testRoot, "outside");
    realMkdirSync(outsideDir, { recursive: true });
    const outsidePath = path.join(outsideDir, "openclaw-demo");
    realWriteFileSync(outsidePath, "outside");

    await expect(movePathToTrash(outsidePath)).rejects.toThrow(
      "Refusing to trash path outside allowed roots",
    );
  });

  it("refuses to use a symlinked trash directory", async () => {
    const { movePathToTrash } = await import("./trash.js");
    const realTrashDir = path.join(testRoot, "real-trash");
    realRmSync(path.join(homeDir, ".Trash"), { recursive: true, force: true });
    realMkdirSync(realTrashDir, { recursive: true, mode: 0o700 });
    fs.symlinkSync(realTrashDir, path.join(homeDir, ".Trash"), "dir");
    vi.spyOn(fs, "mkdirSync").mockImplementation(() => undefined);

    await expect(movePathToTrash(writeTrashTarget())).rejects.toThrow(
      "Refusing to use non-directory/symlink trash directory",
    );
  });

  it("falls back to copy and remove when rename crosses filesystems", async () => {
    const { movePathToTrash } = await import("./trash.js");
    const exdev = Object.assign(new Error("cross-device"), { code: "EXDEV" });
    vi.spyOn(fs, "renameSync").mockImplementationOnce(() => {
      throw exdev;
    });
    const cpSync = vi.spyOn(fs, "cpSync");
    const rmSync = vi.spyOn(fs, "rmSync");
    const target = writeTrashTarget();

    const moved = await movePathToTrash(target);
    expectMovedPath(moved, target);
    expect(fs.readFileSync(moved, "utf8")).toBe("demo");
    expect(cpSync).toHaveBeenCalledWith(target, moved, {
      recursive: true,
      force: false,
      errorOnExist: true,
    });
    expect(rmSync).toHaveBeenCalledWith(target, { recursive: true, force: false });
  });

  it("retries copy fallback when the copy destination is created concurrently", async () => {
    const { movePathToTrash } = await import("./trash.js");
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
    expectMovedPath(moved, target);
    expect(fs.readFileSync(moved, "utf8")).toBe("demo");
    const firstDestination = String(cpSync.mock.calls[0]?.[1]);
    expect(mkdtempSync).toHaveNthReturnedWith(1, path.dirname(firstDestination));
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
    const { movePathToTrash } = await import("./trash.js");
    const collision = Object.assign(new Error("exists"), { code: "EEXIST" });
    const mkdtempSync = vi.spyOn(fs, "mkdtempSync");
    const renameSync = vi.spyOn(fs, "renameSync").mockImplementationOnce(() => {
      throw collision;
    });
    const target = writeTrashTarget();

    const moved = await movePathToTrash(target);
    expectMovedPath(moved, target);
    expect(fs.readFileSync(moved, "utf8")).toBe("demo");
    const firstDestination = String(renameSync.mock.calls[0]?.[1]);
    expect(mkdtempSync).toHaveNthReturnedWith(1, path.dirname(firstDestination));
    expect(mkdtempSync).toHaveNthReturnedWith(2, path.dirname(moved));
    expect(path.dirname(firstDestination)).not.toBe(path.dirname(moved));
    expect(path.basename(firstDestination)).toBe(path.basename(target));
    expect(renameSync).toHaveBeenNthCalledWith(1, target, firstDestination);
    expect(renameSync).toHaveBeenNthCalledWith(2, target, moved);
    expect(Date.now).toHaveBeenCalledTimes(1);
  });
});
