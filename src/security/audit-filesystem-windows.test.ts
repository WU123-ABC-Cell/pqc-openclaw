// Covers filesystem audit findings derived from structured Windows ACLs.
import fs from "node:fs/promises";
import path from "node:path";
import { configureFsSafeNative, getFsSafeNativeConfig } from "@openclaw/fs-safe/config";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { collectSecurityAuditFindings } from "./audit.test-support.js";
import { AsyncTempCaseFactory } from "./test-temp-cases.js";

const windowsAuditEnv = {
  USERNAME: "Tester",
  USERDOMAIN: "DESKTOP-TEST",
};
const CURRENT_USER_SID = "S-1-5-21-1-2-3-1001";
const FULL_CONTROL = 0x1f01ff;
const READ_AND_EXECUTE = 0x1200a9;

function allowAce(sid: string, mask: number) {
  return { sid, mask, deny: false, inheritOnly: false };
}

const trustedAces = [allowAce("S-1-5-18", FULL_CONTROL), allowAce(CURRENT_USER_SID, FULL_CONTROL)];
const permissionCheckIds = new Set([
  "fs.state_dir.perms_world_writable",
  "fs.state_dir.perms_group_writable",
  "fs.state_dir.perms_readable",
  "fs.config.perms_writable",
  "fs.config.perms_world_readable",
  "fs.config.perms_group_readable",
]);

describe("security audit filesystem Windows findings", () => {
  const tempCases = new AsyncTempCaseFactory("openclaw-security-audit-win-");
  const nativeConfig = getFsSafeNativeConfig();

  beforeAll(async () => {
    await tempCases.setup();
    // Exercise the PowerShell descriptor contract even on a Windows test host.
    configureFsSafeNative({ mode: "off" });
  });

  afterAll(async () => {
    configureFsSafeNative(nativeConfig);
    await tempCases.cleanup();
  });

  it.each([
    { name: "trusted principals only", extraAces: [], expected: [] },
    {
      name: "Users can read and execute",
      extraAces: [allowAce("S-1-5-32-545", READ_AND_EXECUTE)],
      expected: [{ checkId: "fs.state_dir.perms_readable", severity: "warn" }],
    },
    {
      name: "Anonymous Logon has full control",
      extraAces: [allowAce("S-1-5-7", FULL_CONTROL)],
      expected: [{ checkId: "fs.state_dir.perms_world_writable", severity: "critical" }],
    },
  ])("reports permissions when $name", async ({ extraAces, expected }) => {
    const tmp = await tempCases.makeTmpDir("descriptor");
    const stateDir = path.join(tmp, "state");
    const configPath = path.join(stateDir, "openclaw.json");
    await fs.mkdir(stateDir, { recursive: true });
    await fs.writeFile(configPath, "{}\n", "utf-8");

    const aclByPath = new Map([
      [stateDir, [...trustedAces, ...extraAces]],
      [configPath, trustedAces],
    ]);
    const queried = new Set<string>();
    const findings = await collectSecurityAuditFindings(
      { agents: { list: [{ id: "main", default: true }] } },
      {
        stateDir,
        configPath,
        includeFilesystem: true,
        configSnapshot: null,
        platform: "win32",
        env: windowsAuditEnv,
        execIcacls: async (command, args) => {
          const encodedCommand = args.at(-1);
          if (
            path.win32.basename(command).toLowerCase() !== "powershell.exe" ||
            args.at(-2) !== "-EncodedCommand" ||
            !encodedCommand
          ) {
            throw new Error("Unexpected ACL command");
          }
          const script = Buffer.from(encodedCommand, "base64").toString("utf16le");
          for (const [target, aces] of aclByPath) {
            if (script.includes(`'${Buffer.from(target, "utf8").toString("base64")}'`)) {
              queried.add(target);
              return {
                stdout: JSON.stringify({
                  ownerSid: CURRENT_USER_SID,
                  currentUserSid: CURRENT_USER_SID,
                  daclPresent: true,
                  aces,
                  complete: true,
                  remote: false,
                }),
                stderr: "",
              };
            }
          }
          throw new Error("Unexpected ACL target");
        },
      },
    );

    expect(queried).toEqual(new Set([stateDir, configPath]));
    expect(
      findings
        .filter((finding) => permissionCheckIds.has(finding.checkId))
        .map(({ checkId, severity }) => ({ checkId, severity })),
    ).toEqual(expected);
  });
});
