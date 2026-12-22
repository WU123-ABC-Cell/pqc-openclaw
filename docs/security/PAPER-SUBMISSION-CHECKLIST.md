---
title: "PQC submission evidence checklist"
summary: "Match PQC claims to a tested commit and distinguish historical measurements from hosted checks."
read_when:
  - Reviewing the scope and provenance of PQC verification results
---

# Paper submission evidence checklist

Record the exact commit, execution environment, and run link for each claim.
See §3 for hosted evidence on the review branch.

## 1. Historical local verification

On 2026-09-07, the local checks for `master` commit `d3b940a21e` completed
while hosted runs stopped before runner allocation. That local baseline covered
the following checks.

- `pnpm tsgo:core`;
- 277 focused Vitest tests across the PQC unit and infrastructure suites;
- all 20 focused mlock-helper tests;
- a real Linux native-addon locked + `MADV_DONTDUMP` mapping roundtrip;
- five deploy harnesses under `scripts/pqc-e2e/`;
- a complete isolated `--sandbox-root` install, build, and artifact check; and
- integrity validation of all 14 checked-in cache-timing reports.

These are separate validation layers. Do not add them into a synthetic
"invariants" total, and do not describe local results as equivalent to hosted
CI green.

## 2. Evidence index

| Claim or control                  | Current evidence                                                      |
| --------------------------------- | --------------------------------------------------------------------- |
| ML-DSA / ML-KEM integration       | focused tests selected by `.github/workflows/pqc-ci.yml`              |
| Wrap-key lifecycle                | `src/security/*keyring*.test.ts`, `src/security/mlock-helper.test.ts` |
| Linux swap protection             | `pnpm build:native` plus native 32-byte lock/unlock roundtrip         |
| Historical cache-timing summaries | `docs/security/ct-reports/*/report.json`                              |
| Evidence integrity                | `node scripts/check-pqc-cache-timing-evidence.mjs`                    |
| Deployment scripts                | five harnesses under `scripts/pqc-e2e/`                               |
| Full installer workspace          | `.github/workflows/pqc-deploy-e2e.yml` sandbox install job            |
| Threats and limitations           | `docs/security/constant-time-audit.md`, `docs/security/MLOCK.md`      |

The 14 JSON reports are retained historical measurements, not fresh
benchmarks of the current checkout. Their recorded maximum is `|t| = 1.983`
against threshold 4.5. This means the recorded experiment did not observe a
statistically significant difference above its chosen threshold; it does not
prove constant-time behavior or absence of side channels.

## 3. Hosted verification by commit

The following GitHub Actions runs passed on review commit
`053059139345eaea9b2bad4f5a7f29fb7240c6d9`.

| Run                                                                                                   | Evidence and limits                                                                                                                                                                        |
| ----------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [CI #231](https://github.com/WU123-ABC-Cell/pqc-openclaw/actions/runs/50984370496)                    | 131 jobs succeeded and six were skipped. Native Windows, macOS, iOS, and Android acceptance remains separate.                                                                              |
| [PQC CI #215](https://github.com/WU123-ABC-Cell/pqc-openclaw/actions/runs/50990365649)                | 462 focused tests passed. The Swift-created version-zero database adoption test was skipped. Two Nostr gateway lifecycle tests and four Linux installed-package deletion scenarios passed. |
| [PQC deploy validation #194](https://github.com/WU123-ABC-Cell/pqc-openclaw/actions/runs/50990373905) | Five deployment harnesses, an isolated install and build, and gateway token checks. Live systemd and Docker require separate validation.                                                   |
| [PQC side-channel #190](https://github.com/WU123-ABC-Cell/pqc-openclaw/actions/runs/50990383869)      | Linux native secure mapping and integrity checks on 14 historical reports. The run collected no new timing measurements.                                                                   |

## 4. Claims that are safe to make

- The recorded 2026-08 timing campaign covered 14 user-space operations and 14
  cache-hierarchy operation reports across 129,200 historical trials.
- All 14 retained cache-timing reports pass the current integrity checker; the
  maximum recorded absolute t-statistic is 1.983 under a 4.5 threshold.
- The Linux native addon has completed a real mlock/munlock roundtrip locally.
- The installer and five deployment harnesses completed local isolated checks.
- The implementation has a repository self-audit and an explicit limitations
  list.

## 5. Claims that are not safe to make

- "All platforms passed" based on a successful workflow with skipped jobs.
- "The release passed CI" based on runs from a different commit.
- "No timing leak" or "verified constant-time" based only on thresholded,
  environment-specific historical measurements.
- "A plain in-place `mlock` event prevents core dumps." Only the Linux
  `native-secure-mapping` path applies `MADV_DONTDUMP`; other locking paths
  protect against swap only.
- Node 24.15.0 provides `process.mlock`; it does not.
- The installer automatically writes an OS keyring or a cron entry. Linux uses
  a systemd backup timer; other schedulers remain operator-managed.
- The project has received an independent third-party cryptographic audit or
  FIPS 140-3 validation.

## 6. Audit-grade backlog

- independent third-party cryptographic review
- fresh reproducible timing measurements for the current checkout
- per-operation cache tests and active PRIME+PROBE / FLUSH+RELOAD work
- hardware counters, EM/power analysis, and fault injection
- secure-memory backend and build validation on Linux arm64, macOS, and Windows for the release candidate
- hosted verification of the exact submission commit, with skips and environment limits recorded

## 7. Historical note

Earlier snapshots used totals such as `301/301`, `220`, or `206` and referenced
an external `pqc-fork-scripts/` directory. Those values describe dated local
campaigns and must not be presented as the current aggregate gate. Current
repository-owned evidence lives under `docs/security/ct-reports/`,
`scripts/pqc-e2e/`, and the workflows linked in §3.
