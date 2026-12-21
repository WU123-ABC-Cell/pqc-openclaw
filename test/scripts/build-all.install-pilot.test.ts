// A private installer entry needs both supervisor assets and recovery support.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { expectDefined } from "@openclaw/normalization-core";
import { describe, expect, it } from "vitest";
import {
  BUILD_ALL_PROFILES,
  resolveBuildAllStep,
  resolveBuildAllStepCacheState,
  resolveBuildAllStepOnCacheHit,
  resolveBuildAllSteps,
} from "../../scripts/build-all.mjs";

const pilotOptions = {
  platform: "linux",
  arch: "x64",
  env: { OPENCLAW_BUILD_PQC_INSTALL_PILOT: "1" },
} as const;
const helpers = ["copy-pilot-assets", "build-pilot-recovery"];

function runtimeStep(steps: ReturnType<typeof resolveBuildAllSteps>) {
  return expectDefined(
    steps.find((step) => step.label === "tsdown" || step.label === "tsdown-unified"),
    "runtime bundle",
  );
}

describe("private installer packaging", () => {
  it("ships the Linux x64 entry with both helpers before full build metadata", () => {
    const steps = resolveBuildAllSteps("full", pilotOptions);
    const labels = steps.map((step) => step.label);
    expect(labels.filter((label) => helpers.includes(label))).toEqual(helpers);
    expect(labels.slice(-5)).toEqual([
      "ui:build",
      ...helpers,
      "write-build-info",
      "write-cli-startup-metadata",
    ]);
    const runtime = runtimeStep(steps);
    for (const step of [
      runtime,
      expectDefined(resolveBuildAllStepOnCacheHit(runtime), "cache hit"),
    ]) {
      const child = resolveBuildAllStep(step, { env: {} });
      expect(child.options.env.OPENCLAW_TSDOWN_PQC_INSTALL_PILOT).toBe("1");
    }
  });

  it.each([
    { profile: "full", options: { ...pilotOptions, env: {} }, reason: "default" },
    {
      profile: "full",
      options: { ...pilotOptions, env: { OPENCLAW_BUILD_PQC_INSTALL_PILOT: "true" } },
      reason: "invalid flag",
    },
    { profile: "full", options: { ...pilotOptions, platform: "win32" }, reason: "Windows" },
    { profile: "full", options: { ...pilotOptions, platform: "darwin" }, reason: "macOS" },
    { profile: "full", options: { ...pilotOptions, arch: "arm64" }, reason: "Linux arm64" },
    ...Object.keys(BUILD_ALL_PROFILES)
      .filter((name) => name !== "full")
      .map((profile) => ({
        profile,
        options: pilotOptions,
        reason: "non-package profile",
      })),
  ] as const)("omits the entry and helpers for $profile ($reason)", ({ profile, options }) => {
    const steps = resolveBuildAllSteps(profile, options);
    expect(steps.some((step) => helpers.includes(step.label))).toBe(false);
    const child = resolveBuildAllStep(runtimeStep(steps), {
      env: { ...options.env, OPENCLAW_TSDOWN_PQC_INSTALL_PILOT: "1" },
    });
    expect(child.options.env.OPENCLAW_TSDOWN_PQC_INSTALL_PILOT).toBe("0");
  });

  it("keeps private declaration inputs separate from normal builds", () => {
    const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), "openclaw-pilot-cache-"));
    try {
      fs.writeFileSync(path.join(rootDir, "tsdown.config.ts"), "export default {};");
      const plain = runtimeStep(resolveBuildAllSteps("full"));
      const pilot = runtimeStep(resolveBuildAllSteps("full", pilotOptions));
      const signature = (step: typeof pilot) =>
        expectDefined(
          resolveBuildAllStepCacheState(step, { rootDir, env: pilotOptions.env }).signature,
          "cache signature",
        );
      const ordinaryKey = signature(plain);
      let pilotKey = signature(pilot);
      expect(pilotKey).not.toBe(ordinaryKey);
      for (const name of ["child/inspect.mjs", "migration/publish.mjs", "pilot-pins.json"]) {
        const file = path.join(rootDir, name);
        fs.mkdirSync(path.dirname(file), { recursive: true });
        fs.writeFileSync(file, "{}");
        const next = signature(pilot);
        expect(next).not.toBe(pilotKey);
        expect(signature(plain)).toBe(ordinaryKey);
        pilotKey = next;
      }
    } finally {
      fs.rmSync(rootDir, { recursive: true, force: true });
    }
  });
});
