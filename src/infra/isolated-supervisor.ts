import { fileURLToPath } from "node:url";
const supervisor = fileURLToPath(new URL("./pqc-install-pilot/supervisor.py", import.meta.url));
const python = "/usr/bin/python3";
export function groupPrefix(fd: number | "check" | "accept-prepared") {
  return [python, "-I", "-S", supervisor, process.execPath, String(fd)];
}
