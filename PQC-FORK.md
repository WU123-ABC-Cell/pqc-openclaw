# PQC fork: scope, deployment, and limitations

This public fork adds post-quantum identity and key-exchange paths, hardened
wrap-key handling, repository-owned deployment tooling, and retained
side-channel evidence to OpenClaw. It is maintained independently from
`openclaw/openclaw`.

## Review evidence

Four hosted workflows passed on review commit
`053059139345eaea9b2bad4f5a7f29fb7240c6d9`. These results apply to that
commit only. Production approval remains open.

- [CI #231](https://github.com/WU123-ABC-Cell/pqc-openclaw/actions/runs/50984370496) completed with 131 successful jobs and six skipped jobs. Native Windows, macOS, iOS, and Android acceptance remains separate.
- [PQC CI #215](https://github.com/WU123-ABC-Cell/pqc-openclaw/actions/runs/50990365649) passed 462 focused tests with one skip. Two Nostr gateway lifecycle tests and four Linux installed-package deletion scenarios also passed.
- [PQC deploy validation #194](https://github.com/WU123-ABC-Cell/pqc-openclaw/actions/runs/50990373905) covered five deployment harnesses, an isolated installation, and gateway token checks. Live systemd activation and Docker deployment need separate evidence.
- [PQC side-channel #190](https://github.com/WU123-ABC-Cell/pqc-openclaw/actions/runs/50990383869) verified the Linux secure mapping and the integrity of 14 historical reports. It collected no new timing measurements.

### Historical local baseline

The 2026-09-10 baseline passed locally on Linux x64 / Node 24.16.0:

- `pnpm tsgo:core`;
- 277 focused Vitest tests across the PQC, state, and secure-memory paths;
- a native secure-mapping kernel probe showing locked, non-dumpable memory and
  finalizer cleanup;
- five deploy harnesses under `scripts/pqc-e2e/`;
- a complete isolated installer/build/artifact check; and
- integrity validation of all 14 checked-in cache-timing reports.

## What the fork implements

| Area                    | Fork behavior                                                        |
| ----------------------- | -------------------------------------------------------------------- |
| Signatures              | ML-DSA-44/65/87 support; ML-DSA-65 is the primary PQC profile        |
| Key encapsulation       | ML-KEM-512/768/1024 support; ML-KEM-768 is the primary profile       |
| Secret wrapping         | AES-256-GCM                                                          |
| Device identity storage | additive SQLite migration with nullable PQC columns                  |
| Wrap-key providers      | file, environment, OS-keyring, and composite provider APIs           |
| RAM swap protection     | feature-detected runtime hook or checked-in Linux native addon       |
| Deployment tooling      | installer, healthcheck, backup, Prometheus collector, five harnesses |

Classic algorithms remain where compatibility requires them. Do not describe
the fork as having replaced every Ed25519/x25519/AES-128 use without a fresh,
whole-repository call-path audit.

## Wrap-key provisioning

On a fresh Linux installation, the installer writes a 32-byte base64url key
to `$STATE_DIR/wrap-key.b64` (mode 0600). The gateway unit uses
`OPENCLAW_WRAP_KEY_FILE` to locate it. The gateway token lives separately in
`/etc/pqc-openclaw/openclaw.env` (root-owned, mode 0600).

A reinstall keeps the existing key. If the key is missing and the installer
finds encrypted identities or cannot inspect existing state, it stops key
provisioning. Restore the original key before retrying.

The installer does not populate an OS keyring. `OsKeyring` and
`CompositeKeyring` exist in the runtime, but migration to a platform keyring is
an explicit operator procedure because it may need an interactive unlock. There
is no checked-in one-command migration wrapper in the current tree.

Never replace or delete a wrap key while ciphertext still depends on it.
Current operator docs treat key rotation as unsupported until a reviewed,
transactional rewrap procedure is available.

## Memory locking

`src/security/mlock-helper.ts` chooses the first available backend:

1. the package-relative native addon for wrap-key secure mappings;
2. an in-place lock using `process.mlock` / `process.munlock` when available,
   or the native addon;
3. a warned no-op.

The standard Linux installer and default Docker image build and include the
native addon. When running from a Linux source checkout, build it explicitly:

```bash
pnpm build:native
node scripts/run-vitest.mjs run src/security/mlock-helper.test.ts
```

`mlock(2)` protects against swap. The Linux `native-secure-mapping` backend
also applies `MADV_DONTDUMP` to its own pages. Ordinary in-place locks lack
that protection. See `docs/security/MLOCK.md`.

## Linux evaluation install

Use test credentials. On a Linux host with active systemd and `systemctl`,
the installer enables and starts the daily backup timer by default. Pass
`--skip-backup-timer` to omit both backup units on this installation.
The gateway needs a separate start.

The installer copies `git archive HEAD`. Keep the install root outside the
checkout. Compare the printed commit with the revision you intend to evaluate.
The earlier CI links cover only their recorded revision.

```bash
git clone --branch review/linux-x64-install-recovery-20261221 \
  https://github.com/WU123-ABC-Cell/pqc-openclaw.git pqc-openclaw-source
cd pqc-openclaw-source
git rev-parse HEAD
```

After verifying the revision, install and review the summary before starting
the gateway on a systemd host.

```bash
sudo bash scripts/install-pqc.sh \
  --install-root /opt/pqc-openclaw \
  --state-dir /var/lib/pqc-openclaw \
  --service-user pqc-openclaw \
  --node-version 24.16.0
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now pqc-openclaw
systemctl list-timers pqc-openclaw-backup.timer
curl -fsS --retry 20 --retry-delay 1 --retry-connrefused --max-time 5 http://127.0.0.1:18789/healthz &&
  sudo /usr/local/bin/healthcheck-pqc.sh --skip-keyring
```

The installer checks Node and the repository pnpm pin, builds the workspace
and Linux addon, and installs healthcheck, backup, and Prometheus wrappers.
Schedule the Prometheus collector separately.

The backup timer targets 03:00 host time with up to 15 minutes of random
delay and catches up after downtime. Without active systemd or `systemctl`,
the installer writes the units and warns that activation was skipped.
`--skip-systemd` skips all unit generation and initial gateway configuration.
Neither skip option disables a timer that is already active.

For isolated Linux validation, `--sandbox-root PATH` requires an existing,
empty, non-symlink directory owned by the caller with mode 0700. Sandbox mode
does not modify host users, services, `/etc`, or `/usr/local`.

## Verification commands

```bash
pnpm tsgo:core
node scripts/check-pqc-cache-timing-evidence.mjs
node scripts/run-vitest.mjs run src/security/mlock-helper.test.ts
```

The exact focused CI file list is defined in `.github/workflows/pqc-ci.yml`.
Deployment harnesses are under `scripts/pqc-e2e/`; the full sandbox install is
defined by `.github/workflows/pqc-deploy-e2e.yml`.

The 14 reports in `docs/security/ct-reports/` are historical measurements. The
integrity checker confirms their schema, coverage, and threshold claims; it does
not rerun the benchmark. Their recorded maximum `|t|` is 1.983 under threshold
4.5. This supports the limited statement that no statistically significant
difference exceeded that threshold in the recorded environment. It is not proof
of constant-time behavior.

## Explicit limitations

- The project has no independent third-party cryptographic audit.
- It is not FIPS 140-3 certified, and JavaScript PQC operations are not provided
  by an OpenSSL FIPS module.
- Timing evidence is fixed, environment-specific, and not a fresh benchmark of
  every current commit.
- Per-operation cache testing, active PRIME+PROBE/FLUSH+RELOAD, hardware
  counters, EM/power analysis, and fault injection remain untested.
- Confirm secure-memory behavior on Linux arm64, macOS, and Windows for the
  exact release candidate. The Linux x64 result covers only its own backend.
- macOS service management is manual.
- `backup-pqc.sh --verify` checks the extracted `state/openclaw.sqlite` or
  legacy `state.db` with SQLite's `PRAGMA integrity_check`. Verify recovery
  separately by restoring a backup with its original key in isolation.

## Documentation map

- `README.md` — overview and quick start
- `docs/USER_GUIDE.md` — first install and normal use
- `docs/security/OPERATIONS.md` — on-call and recovery runbook
- `docs/security/MIGRATION.md` — upstream-to-fork migration
- `docs/security/MLOCK.md` — memory-lock design and limits
- `docs/security/constant-time-audit.md` — self-audit
- `docs/security/PAPER-SUBMISSION-CHECKLIST.md` — evidence and claim boundaries
- `SECURITY.md` — vulnerability reporting
