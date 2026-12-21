import { AsyncLocalStorage } from "node:async_hooks";

// Only the isolated installer sets this scope while holding the root lock.
export const npmLock = new AsyncLocalStorage<{
  fd: number;
  root: string;
  confirm: (fd: number) => void;
}>();
type Result = { ok: true } | { ok: false; error: string; code?: string };
type Request = {
  root: string;
  expectedRoot: { dev: number | bigint; ino: number | bigint };
  targetName: string;
  source: string;
  mode: "install" | "update";
  sourceHardlinks: "reject" | "package-manager";
  hasDeps: boolean;
  warn?: (message: string) => void;
  preparePackage: (stageDir: string) => Promise<Result>;
};
export const isolatedPublisher = new AsyncLocalStorage<(request: Request) => Promise<Result>>();
