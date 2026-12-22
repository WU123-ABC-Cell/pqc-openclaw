---
title: "PQC OpenClaw user guide"
summary: "Install the PQC fork for evaluation, start the gateway, and verify scheduled backups."
read_when:
  - Setting up an isolated PQC OpenClaw evaluation
  - Checking gateway startup or backup scheduling
---

# USER_GUIDE — PQC OpenClaw Fork

**Audience**: an end user who has just cloned this repo and wants to
get a working post-quantum-hardened OpenClaw instance running on
their own machine or in a container. This is the step-by-step
"how to actually use the product" doc that goes with the repository README.

**Prerequisite**: a working terminal, basic shell literacy, ~30
minutes of focused time. The guide assumes Linux (Ubuntu 22.04+),
with macOS 13+ and WSL2 Ubuntu noted where the steps differ.

**Not for**:

- On-call SREs (you want [OPERATIONS](/security/OPERATIONS))
- Auditors / academics (you want [the whitepaper](/security/pqc-whitepaper))
- People migrating from upstream OpenClaw ([MIGRATION](/security/MIGRATION))
- The impatient (the 5-minute quick start is in the repository README)

---

## 0. What you have when this guide is done

On a fresh Linux installation, the gateway uses a private file-backed wrap
key at `$STATE_DIR/wrap-key.b64` and listens on loopback port 18789 after
you start it. Use test credentials and data.

With active systemd and `systemctl`, the installer **enables and starts the
daily backup timer**. To omit it on a fresh install, add `--skip-backup-timer`
to the command in §1.1. You start the gateway separately (§2.1) and schedule
the Prometheus collector yourself.

---

## 1. Install

Use the review branch for the examples below. Verify the printed commit
against the revision you intend to test before installing. The hosted
results in the [evidence checklist](/security/PAPER-SUBMISSION-CHECKLIST)
apply only to the commit listed there.

```sh
git clone --branch review/linux-x64-install-recovery-20261221 \
  https://github.com/WU123-ABC-Cell/pqc-openclaw.git
cd pqc-openclaw
git rev-parse HEAD
```

### 1.1 Linux (Ubuntu 22.04+ / Debian 12+)

```sh
# Install the Node.js version pinned by .nvmrc
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash
source "$HOME/.nvm/nvm.sh"
nvm install
nvm use    # reads .nvmrc

# Run the installer
sudo bash scripts/install-pqc.sh
```

The default Linux installer takes these steps.

1. Check the requested Node version and repository-pinned pnpm version.
2. Copy the committed workspace and install the healthcheck, backup, and Prometheus wrappers.
3. Run `pnpm install --frozen-lockfile`, `pnpm run build`, and `pnpm run build:native`.
4. Keep the existing wrap key or provision a fresh 32-byte key (mode 0600) for new state.
5. Create the root-owned gateway token file at `/etc/pqc-openclaw/openclaw.env` (mode 0600) if missing.
6. Initialize a local loopback gateway if neither current nor legacy configuration exists. Write the systemd units and activate the backup timer when systemd is available.

If the key is missing and the installer finds encrypted identities or cannot
inspect existing state, stop and restore the original key. A new key cannot
recover those identities.

To keep an existing OS keyring deployment through a reinstall, make the service,
account and key ID explicit in the root-owned environment file or a systemd
drop-in. Preserve the key ID used to wrap existing identities. Setting up an OS
keyring can require an interactive unlock.

### 1.2 macOS 13+ (manual service management)

```sh
# Install the version pinned by .nvmrc
brew install nvm    # or use the nvm install script from 1.1
nvm install
nvm use

# The installer currently requires root even on macOS
sudo bash scripts/install-pqc.sh --skip-systemd
```

The installer does not render a launchd plist or write Keychain entries. A
macOS operator must configure both explicitly after reviewing the generated
paths. The Linux systemd flow below does not apply.

### 1.3 WSL2 Ubuntu (20.04+)

Check the same conditions the Linux installer uses before following §1.1.

```sh
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null; then
  echo "Expect automatic backup timer activation"
else
  echo "Expect unit files only"
fi
```

Without active systemd or `systemctl`, the installer writes the units and
warns that the timer could not start. Use the foreground command in §2.1
and arrange backups separately.

### 1.4 Container (Docker / Podman)

Use an isolated host or restrict inbound traffic. Follow the header in
`docker-compose.pqc.yml` to prepare test secrets and host directories.
Keep the same shell and mount settings throughout.

```sh
docker compose -f docker-compose.pqc.yml build openclaw-gateway
```

**Only for empty state**, initialize a CLI-only gateway with the following
command. Skip this step on upgrades to preserve existing configuration.

```sh
docker compose -f docker-compose.pqc.yml run --rm --no-deps -T \
  --entrypoint node openclaw-gateway dist/index.js config set --batch-json \
  '[{"path":"gateway.mode","value":"local"},{"path":"gateway.controlUi.enabled","value":false}]'
```

Start the gateway and wait for its health check before invoking the CLI.

```sh
docker compose -f docker-compose.pqc.yml up -d --wait openclaw-gateway
docker compose -f docker-compose.pqc.yml run --rm -T openclaw-cli health

# Run the mounted healthcheck against container paths
docker compose -f docker-compose.pqc.yml exec openclaw-gateway \
    bash /usr/local/bin/healthcheck-pqc.sh \
    --port 18789 --state-dir /home/node/.openclaw \
    --install-root /app --wrap-key-file /run/secrets/wrap_key \
    --skip-keyring --json
```

The Compose evaluation recipe (`docker-compose.pqc.yml`) configures
read-only rootfs, cap-drop on `NET_RAW` /
`NET_ADMIN` / `SYS_PTRACE` / `SYS_ADMIN`, no-new-privileges,
non-root user 1000:1000, mem_limit 1g, and pids_limit 256. Docker
uses the daemon's configured seccomp policy because this recipe does
not override it. See the file header for the full rationale and
verify security settings on the target Docker host.

### 1.5 What `install-pqc.sh` accepts

```sh
bash scripts/install-pqc.sh --help
```

- `--skip-backup-timer` omits the backup service and timer but keeps the gateway unit.
- `--skip-systemd` skips all units and initial gateway configuration. Supply a local gateway configuration before manual startup.
- `--skip-keyring` skips wrap-key file provisioning. Verify your key source before startup.
- `--skip-build` skips the application and native addon builds. Verify both existing outputs before startup.
- `--sandbox-root PATH` isolates the Linux installation and leaves host services alone. Use an existing empty directory owned by the caller with mode 0700 and no symlink.

Neither systemd skip option disables a previously enabled timer. Check the
actual schedule in §4 after a reinstall.

---

## 2. First-time setup

The installer leaves you with the daemon installed but not
running. This section brings it up for the first time and
verifies each piece is healthy.

### 2.1 Start the daemon

On Linux with systemd, start the gateway as a service.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now pqc-openclaw
```

Without systemd, run the gateway in the foreground using the default Linux
paths and the generated loopback configuration.

```sh
sudo bash -ec '
  cd /opt/pqc-openclaw
  set -a; source /etc/pqc-openclaw/openclaw.env; set +a
  export OPENCLAW_STATE_DIR=/var/lib/pqc-openclaw
  export OPENCLAW_WRAP_KEY_FILE="$OPENCLAW_STATE_DIR/wrap-key.b64"
  exec runuser -u pqc-openclaw -- node dist/index.js gateway
'
```

### 2.2 Smoke test the HTTP endpoint

```sh
curl -fsS --retry 20 --retry-delay 1 --retry-connrefused --max-time 5 http://127.0.0.1:18789/healthz
# → {"ok":true,"status":"live"}
```

A 200 OK here confirms liveness only. Check readiness separately.
A connection refusal can mean the daemon is not
listening yet — check `journalctl -u pqc-openclaw -n 50` (Linux)
or `log show --predicate 'process == "pqc-openclaw"' --last 1m`
(macOS).

### 2.3 Run the 8-check healthcheck

```sh
sudo bash /usr/local/bin/healthcheck-pqc.sh --json --skip-keyring | jq
```

Require `summary.fail` to be zero. The exact pass/warn split varies with
optional host capabilities and whether the gateway has emitted PQC events.
Example (abridged):

```json
{
  "summary": {"pass": 6, "warn": 2, "fail": 0},
  "checks": [
    {"check": "node-version", "status": "ok", "detail": "supported"},
    {"check": "mlock", "status": "warn", "detail": "unavailable: no process or native locking backend loaded"},
    ...
  ]
}
```

The `mlock` check attempts to lock a synthetic buffer in the healthcheck
process. A `verified` result confirms that operation. An `unavailable` result
means no backend loaded or the operation failed. A `skipped` result means the
compiled probe could not report an outcome. The gateway's live key pages are
outside this check. The default at-rest source remains the mode-0600 file. See
[OPERATIONS](/security/OPERATIONS#5-when-to-page-the-security-team)
for the threat-model reasoning.

A `fail` on any other check is a problem — jump to
[OPERATIONS](/security/OPERATIONS#2-the-five-things-that-will-page-you-and-what-to-do)
and follow the recovery steps for the matching check name.

### 2.4 Verify the default wrap-key file

```sh
sudo test -f /var/lib/pqc-openclaw/wrap-key.b64
sudo stat -c '%a %U:%G %n' /var/lib/pqc-openclaw/wrap-key.b64
```

Expect mode 600 and the configured service user as owner. After an explicit OS
keyring migration, pass matching service/account values to the healthcheck.
See [MLOCK](/security/MLOCK).

---

## 3. Daily operations

### 3.1 Start / stop / restart

```sh
# Linux
sudo systemctl start pqc-openclaw
sudo systemctl stop pqc-openclaw
sudo systemctl restart pqc-openclaw

# macOS (only after you have installed your own launchd plist)
sudo launchctl start com.pqc-openclaw
sudo launchctl stop com.pqc-openclaw
sudo launchctl kickstart -k system/com.pqc-openclaw  # restart

# WSL2 / container (foreground)
pkill -f 'dist/index.js gateway'      # stop
sudo -u pqc-openclaw bash -c '...node dist/index.js gateway...' &  # start
```

### 3.2 Check status

```sh
# Linux
sudo systemctl status pqc-openclaw
sudo journalctl -u pqc-openclaw -n 50 --no-pager   # last 50 log lines

# Quick "is it up?" check (no sudo needed)
pgrep -af 'dist/index.js gateway' && echo "RUNNING" || echo "STOPPED"

# macOS
sudo launchctl list | grep pqc-openclaw
log show --predicate 'process == "pqc-openclaw"' --last 5m
```

### 3.3 Inspect PQC events in gateway logs

```sh
sudo journalctl -u pqc-openclaw -f
```

PQC-specific events, when emitted, are tagged `[PQC]` in the ordinary
gateway log stream. There is no separate `pqc-audit.log` sink. These logs
are neither a complete nor a tamper-resistant audit trail:

| Event               | When                         | What it tells you                              |
| ------------------- | ---------------------------- | ---------------------------------------------- |
| `mlock`             | When a cached key is locked  | a runtime or native backend reported success   |
| `munlock`           | When the keyring releases it | the cached key was zeroed and unlock attempted |
| `mlock-unavailable` | Once per process             | neither locking backend is available           |

See [MLOCK](/security/MLOCK) for the full event schema and
what `status:ok` / `status:fail` mean.

### 3.4 Update

Make a verified backup before stopping the gateway. The default backup
preflight checks the running gateway. If the backup reports a warning,
inspect it and confirm the archive passed verification before continuing.

```sh
sudo systemctl start pqc-openclaw-backup.service
sudo journalctl -u pqc-openclaw-backup.service -n 20 --no-pager
```

Use the archive verification step in §4 for this run. If you schedule backups separately, use your
own verified recovery point and repeat `--skip-backup-timer` on reinstall.

From your source checkout, fetch and verify the exact revision you intend
to install. The installed directory contains no Git metadata. Replace the
placeholder with the reviewed commit before running these commands.

```sh
git fetch origin &&
  git checkout --detach "REVIEWED_COMMIT_SHA" &&
  git rev-parse HEAD
```

Once the commit matches, reinstall from that checkout. Restart only after
the installer succeeds.

```sh
sudo systemctl stop pqc-openclaw &&
  sudo bash scripts/install-pqc.sh &&
  sudo systemctl daemon-reload &&
  sudo systemctl start pqc-openclaw &&
  curl -fsS --retry 20 --retry-delay 1 --retry-connrefused --max-time 5 http://127.0.0.1:18789/healthz &&
  sudo bash /usr/local/bin/healthcheck-pqc.sh --json --skip-keyring
```

If the frozen install fails, stop the upgrade and check the error, the
repository pnpm pin, and the committed lockfile before retrying. Keep the
reviewed dependency versions intact.

---

## 4. Backups

The default Linux timer runs daily at 03:00 host time with up to 15 minutes
of random delay. It catches up after downtime. On a systemd host, confirm
the schedule and start one on-demand backup before relying on it.

```sh
systemctl list-timers pqc-openclaw-backup.timer
sudo systemctl start pqc-openclaw-backup.service
sudo journalctl -u pqc-openclaw-backup.service -n 20 --no-pager
```

**Verify the archive from this run.** Find its `backup-complete` event in
the journal and check the timestamp. Replace the placeholder below with the
absolute `path` from that event. The default backup directory is private to
the service account. Require the matching checksum file before invoking
`--verify` because the script only warns when the checksum file is absent.
Verification requires `sqlite3`.

```sh
archive="ABSOLUTE_PATH_FROM_BACKUP_EVENT"
sudo -u pqc-openclaw test -s "$archive.sha256" &&
  sudo -u pqc-openclaw bash /usr/local/bin/backup-pqc.sh --verify "$archive"
```

The default local policy keeps one archive for each of the latest seven UTC
backup dates and one for each of four older ISO weeks. A sparse history may
contain fewer than eleven archives. Manual labeled backups use the same slots;
store any recovery point that must never rotate separately.

For off-host storage, set these variables in the scheduler environment (the
gateway's `/etc/pqc-openclaw/openclaw.env` is not loaded by the backup service).
If a custom file key is inside the state tree, also pass `--wrap-key-file`.

```sh
S3_BUCKET=my-pqc-backups
S3_ENDPOINT=https://s3.us-west-1.amazonaws.com   # optional, for non-AWS
# S3_PREFIX=pqc-openclaw                          # optional, default shown
```

After configuring the systemd backup service environment, trigger a run.

```sh
sudo systemctl start pqc-openclaw-backup.service
sudo journalctl -u pqc-openclaw-backup.service -n 20 --no-pager
```

The backup script can exit with a warning (code 2) that systemd accepts.
Check the script result in the journal. A script exit code of 0 means the tarball was written, sha256-verified, its current
`state/openclaw.sqlite` database passed `PRAGMA integrity_check`, and (if
configured) it was uploaded. Legacy archives containing `state.db` remain
verifiable. The self-check runs before publication, so a corrupt database is
not left behind as an apparently usable restore point.

See [OPERATIONS](/security/OPERATIONS#3-backup-hygiene)
for the full restore-from-backup procedure and retention
tuning.

---

## 5. ML-DSA-65 / ML-KEM-768 quick start

These direct library examples demonstrate the primitives used by the fork. They
are not a claim that the running gateway exposes a raw cryptography API.

### 5.1 ML-DSA-65 sign + verify

```js
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { randomBytes } from "node:crypto";

// Generate a key pair
const { publicKey, secretKey } = ml_dsa65.keygen(randomBytes(32));

// Sign
const message = Buffer.from("the quick brown fox jumps over the lazy dog");
const signature = ml_dsa65.sign(message, secretKey);
// signature is 3309 bytes for ML-DSA-65

// Verify
const ok = ml_dsa65.verify(signature, message, publicKey);
console.log("verified:", ok); // → "verified: true"

// Tamper detection
const tampered = Buffer.from("the quick brown FOX jumps over the lazy dog");
const ok2 = ml_dsa65.verify(signature, tampered, publicKey);
console.log("verified (tampered):", ok2); // → "verified (tampered): false"
```

See the repository tests for integration and tamper-rejection coverage.

### 5.2 ML-KEM-768 encap + decap

```js
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { randomBytes } from "node:crypto";

// Receiver generates a key pair
const { publicKey, secretKey } = ml_kem768.keygen(randomBytes(64));

// Sender encapsulates a shared secret + ciphertext
const { sharedSecret, cipherText } = ml_kem768.encapsulate(publicKey);
// sharedSecret: 32 bytes
// cipherText:   1088 bytes for ML-KEM-768

// Receiver decapsulates the same shared secret from the ciphertext
const recovered = ml_kem768.decapsulate(cipherText, secretKey);

console.log("shared secret match:", Buffer.compare(sharedSecret, recovered) === 0);
// → "shared secret match: true"
```

The shared secret can then be fed into a reviewed KDF/envelope construction; do
not use it as an application protocol without domain separation and key
confirmation appropriate to that protocol.

### 5.3 Legacy Ed25519 clients

This fork does not negotiate or accept Ed25519 device proofs. A client that
cannot produce ML-DSA-65 wire keys and signatures is incompatible with the
gateway and must fail closed. Android uses the bundled Bouncy Castle
implementation. Apple clients require iOS, macOS, or watchOS 26 for CryptoKit
ML-DSA-65.

Upgrading a client creates a new ML-DSA device ID. Authorization associated
with a retired Ed25519 device ID is deliberately not copied; approve the new
pairing request through the normal device-pairing flow.

---

## 6. Frequently asked questions

### 6.1 "How do I activate the Linux mlock backend?"

```sh
# 1. Stop the daemon
sudo systemctl stop pqc-openclaw

# 2. Build the checked-in native addon in the installed tree
cd /opt/pqc-openclaw
sudo sh -c 'umask 022; pnpm build:native'

# 3. Run the compiled probe and look for mlock-probe:verified
node dist/docker-healthcheck.js --probe-mlock

# 4. Restart and verify
sudo systemctl start pqc-openclaw
sudo bash /usr/local/bin/healthcheck-pqc.sh --json --skip-keyring
```

The standard Linux installer and default Docker image include the addon. For a
running Compose deployment, use the container probe in [MLOCK](/security/MLOCK).
On Linux, the addon's dedicated wrap-key mapping protects its decoded key
buffer from swapping and excludes it from core dumps. Ordinary in-place
locking provides swap protection only.

### 6.2 "How do I rotate the wrap key?"

There is no supported operator-facing transactional rewrap command yet. Do not
rotate by deleting key material: doing so makes existing ciphertext and old
backups unreadable. Preserve and verify the old key and backup, then use a
reviewed migration procedure when one is available. Treat generation of a new
key as destructive reinitialization, not routine rotation.

### 6.3 "The healthcheck says `mlock unavailable`. Is this bad?"

It means the healthcheck process found no usable locking backend for its
synthetic test buffer. File permissions independently protect the on-disk key.
Use the probe in §6.1 to check the backend and execution environment; see
[MLOCK](/security/MLOCK) for the effect of host locking limits.

### 6.4 "How do I uninstall?"

```sh
# On a default Linux systemd install, stop new backups first.
sudo systemctl disable --now pqc-openclaw-backup.timer
sudo systemctl show pqc-openclaw-backup.service -p ActiveState -p SubState
```

Let any running backup finish before continuing. If you skipped the backup
units, omit their commands. Stop any external schedules you configured.

```sh
sudo systemctl disable --now pqc-openclaw.service
sudo rm /etc/systemd/system/pqc-openclaw-backup.timer /etc/systemd/system/pqc-openclaw-backup.service
sudo rm /etc/systemd/system/pqc-openclaw.service
sudo systemctl daemon-reload
sudo rm /usr/local/bin/healthcheck-pqc.sh /usr/local/bin/backup-pqc.sh \
  /usr/local/bin/pqc-textfile-collector.sh
```

These commands leave the installation directory, configuration, keys, state,
and backups in place. Protect the retained gateway token. Before removing
any state or key, verify an isolated restore with the original wrap key.
Keep that key separately for as long as any backup depends on it.

### 6.5 "Can I run multiple instances on the same host?"

Yes, with caveats. Use different `--install-root`, `--state-dir`,
and `--service-user` per instance, and bind to different
ports (`--port 28789` etc). The state dirs must not overlap
or you will corrupt one of them. Each instance has its own
wrap key. If using containers, define a separate service, state volume and
credentials for each instance. The repository `docker-compose.pqc.yml`
shows a single-instance evaluation recipe; its tmpfs mounts do not
enable memory locking.

### 6.6 "How do I migrate from upstream OpenClaw?"

See [MIGRATION](/security/MIGRATION). The TL;DR: snapshot the
upstream state, install the PQC fork into a separate root,
copy the state, validate, then switch traffic. Reversibility depends on a
verified snapshot, retained key material, and a rehearsed restore.

### 6.7 "What is the audit-grade story?"

The repository has a self-audit at
[constant-time audit](/security/constant-time-audit) and a historical campaign
of 28 user-space/cache-hierarchy measurements across 129,200 trials. Those
summaries do not prove constant-time behavior or replace independent review.
The fork is for isolated evaluation and research; it is not accepted for
production keys or data. See [the security status](/security/pqc-whitepaper)
for the current evidence and remaining release gates.

### 6.8 "Where do I report a vulnerability?"

See the repository `SECURITY.md`. We aim to acknowledge
within 72 hours and ship a critical fix within 30 days.

---

## 7. Troubleshooting

The 5 most common first-time issues, in order of frequency:

### 7.1 "`[FAIL] node-version: vX.Y.Z (need 22.22.3+, 24.15+, or 25.9+)`"

Your Node is too old. From the source checkout, run `nvm install && nvm use`;
both commands read the current `.nvmrc`.

### 7.2 "`[FAIL] wrap-key-file: not found`"

Do not generate a replacement if encrypted state already exists. Recover the
exact file from the separate offline/KMS recovery channel; hardened state
backups intentionally exclude wrapping keys. On a truly fresh deployment,
rerun the installer from its source checkout to provision the initial file key.

### 7.3 "`[FAIL] healthz: GET /healthz returned 000000`"

The daemon is not listening. Check `journalctl -u pqc-openclaw -n 50`
for the actual error. Common causes:

- Port 18789 already in use: `sudo ss -ltn 'sport = :18789'`
- Wrong working directory: the systemd unit should
  `WorkingDirectory=/opt/pqc-openclaw`. Check
  `systemctl show pqc-openclaw | grep WorkingDirectory`
- Missing env vars: the systemd unit should
  `EnvironmentFile=-/etc/pqc-openclaw/openclaw.env`.
  Check `systemctl show pqc-openclaw | grep EnvironmentFile`

### 7.4 "Restart loop (systemd says `activating` then `failed` repeatedly)"

The fork is crashing within the first second of startup. Tail
the journal:

```sh
sudo journalctl -u pqc-openclaw -n 200 --no-pager | grep -i -E 'error|fatal|cannot|missing'
```

Common causes, in order of frequency:

- Missing wrap key (see §7.2)
- Port 18789 already in use (see §7.3)
- Node version out of range (see §7.1)
- `mlock-helper.ts` missing (`ls /opt/pqc-openclaw/src/security/mlock-helper.ts`;
  if absent, the build was incomplete — re-run `pnpm run build`)
- Disk full (`df -h /var/lib/pqc-openclaw`)

### 7.5 "`backup-pqc.sh` says `[FAIL] lock: another backup-pqc.sh is already running`"

A previous run did not release the lock (crashed mid-run, or
was killed by `kill -9`). Check who holds the lock:

```sh
ls -la /var/backups/pqc-openclaw/.backup.lock
cat /var/backups/pqc-openclaw/.backup.lock/pid
# Cross-reference with `ps -p <pid>` to see if it's still alive
```

If the holder is dead, remove the stale lock:

```sh
sudo rm -rf /var/backups/pqc-openclaw/.backup.lock
sudo bash /usr/local/bin/backup-pqc.sh --verbose
```

For more failure modes, see
[OPERATIONS](/security/OPERATIONS#2-the-five-things-that-will-page-you-and-what-to-do).

---

## 8. Where to go next

If the setup and checks above passed, you have an experimental PQC OpenClaw
instance for isolated evaluation. Next steps:

- **Build something**: import the example apps under repository `examples/`,
  wire them into your own code via the standard OpenClaw client SDK.
- **Rehearse migration**: follow [MIGRATION](/security/MIGRATION)
  with disposable state and test clients; do not move production traffic yet.
- **Audit it**: read [the whitepaper](/security/pqc-whitepaper) +
  [constant-time audit](/security/constant-time-audit). Spot a
  weakness? File an issue or see the repository `SECURITY.md`.
- **Operate it**: bookmark [OPERATIONS](/security/OPERATIONS) for
  the on-call runbook.
- **Get help**: file an issue at
  <https://github.com/WU123-ABC-Cell/pqc-openclaw/issues>.

The cryptography and retained evidence are inspectable; the limits above
still apply to evaluation and release review.
