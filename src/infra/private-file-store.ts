// Creates private fs-safe file stores.
import "./fs-safe-defaults.js";
import { FsSafeError } from "@openclaw/fs-safe/errors";
import {
  fileStore,
  fileStoreSync,
  type FileStore,
  type FileStoreSync,
} from "@openclaw/fs-safe/store";

/** Adds a recovery hint for POSIX private directory permission errors. */
export function addPrivateDirectoryPermissionHint(error: unknown): unknown {
  if (
    process.platform !== "win32" &&
    error instanceof FsSafeError &&
    error.code === "insecure-permissions"
  ) {
    return new FsSafeError(
      error.code,
      `${error.message} If the directory is owned by the account running OpenClaw, use chmod 700 on it and retry.`,
      { cause: error },
    );
  }
  return error;
}

/** Create an async private file store rooted at `rootDir`. */
export function privateFileStore(rootDir: string): FileStore {
  return fileStore({ rootDir, private: true });
}

type PrivateFileStoreSync = FileStoreSync;

/** Create a sync private file store rooted at `rootDir`. */
export function privateFileStoreSync(rootDir: string): PrivateFileStoreSync {
  return fileStoreSync({ rootDir, private: true });
}
