#!/usr/bin/env bash
# install-pqc.sh — one-command install for the PQC OpenClaw fork (production).
#
# This script provisions a supported Node.js runtime when needed,
# installs pnpm + the fork's dependencies, builds the dist tree and native
# secure-memory addon,
# provisions a file-backed fresh 32-byte wrap key, renders a Linux systemd
# unit, and creates the gateway-token environment file. It is idempotent:
# re-running after a
# partial failure picks up where it left off.
#
# Run from a fresh machine (Ubuntu 22.04+, macOS 13+, or WSL2
# Ubuntu). The managed service path is implemented for Linux; macOS requires
# manual service configuration. The fork is installed to $INSTALL_ROOT (default
# /opt/pqc-openclaw). State and the default file-backed key live in
# $OPENCLAW_STATE_DIR (default /var/lib/pqc-openclaw).
#
# NOTE: This is the PQC-fork installer. The upstream OpenClaw
# installer is scripts/install.sh (downloaded via
#   curl -fsSL https://openclaw.ai/install.sh | bash
# ). Use that for the plain upstream install; use this one for
# the PQC fork. OS-keyring migration remains an explicit operator step.
#
# Usage:
#   bash scripts/install-pqc.sh                       # default install
#   bash scripts/install-pqc.sh --install-root /srv/openclaw
#   bash scripts/install-pqc.sh --state-dir /var/lib/openclaw
#   bash scripts/install-pqc.sh --node-version 24.16.0
#   bash scripts/install-pqc.sh --help

set -euo pipefail
umask 077

# ----------------------------------------------------------------------
# Defaults and option parsing
# ----------------------------------------------------------------------

INSTALL_ROOT="${INSTALL_ROOT:-/opt/pqc-openclaw}"
STATE_DIR="${STATE_DIR:-/var/lib/pqc-openclaw}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/pqc-openclaw}"
CONFIG_DIR="${CONFIG_DIR:-/etc/pqc-openclaw}"
NODE_VERSION="${NODE_VERSION:-24.16.0}"
SERVICE_USER="${SERVICE_USER:-pqc-openclaw}"
SKIP_KEYRING=0
SKIP_BUILD=0
SKIP_SYSTEMD=0
SKIP_BACKUP_TIMER=0
SANDBOX_ROOT=""

print_help() {
  cat <<'EOF'
install-pqc.sh — one-command install for the PQC OpenClaw fork

USAGE
  bash scripts/install-pqc.sh [options]

OPTIONS
  --install-root PATH   Where to install the fork.   [default: /opt/pqc-openclaw]
  --state-dir PATH      Where to put state and the live wrap key. [default: /var/lib/pqc-openclaw]
  --backup-dir PATH     Where scheduled backups are stored. [default: /var/backups/pqc-openclaw]
  --node-version VER    Node.js version to install.    [default: 24.16.0]
  --service-user USER   System user for the service.   [default: pqc-openclaw]
  --sandbox-root PATH   Install and build inside an empty 0700 test root.
  --skip-keyring        Skip wrap-key file provisioning.
  --skip-build          Skip dist and native-addon builds (use existing output).
  --skip-systemd        Skip gateway config initialization and all systemd units.
  --skip-backup-timer   Render no daily backup service/timer.
  --help                Show this message.

EXAMPLES
  # Default install on a fresh Ubuntu 22.04 server
  sudo bash scripts/install-pqc.sh

  # Custom install root
  sudo bash scripts/install-pqc.sh --install-root /srv/openclaw

  # Use a specific Node version (recommended for production)
  sudo bash scripts/install-pqc.sh --node-version 24.16.0

REQUIREMENTS
  - Linux (Ubuntu 22.04+), macOS 13+, or WSL2 Ubuntu
  - root for a production install (system user, /opt, /usr/local, systemd)
  - Internet access (for Node + pnpm download)
  - python3 (required for backups, including with --skip-build)
  - make and a C++17 compiler (unless --skip-build)

POST-INSTALL
  Review the summary for skipped steps before starting the gateway.
  On Linux with active systemd and systemctl, the default install enables the backup timer.
  The gateway requires a separate start. Skipping units leaves existing timers unchanged.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install-root)  INSTALL_ROOT="$2"; shift 2 ;;
    --state-dir)     STATE_DIR="$2"; shift 2 ;;
    --backup-dir)    BACKUP_DIR="$2"; shift 2 ;;
    --node-version)  NODE_VERSION="$2"; shift 2 ;;
    --service-user)  SERVICE_USER="$2"; shift 2 ;;
    --sandbox-root)  SANDBOX_ROOT="$2"; shift 2 ;;
    --skip-keyring)  SKIP_KEYRING=1; shift ;;
    --skip-build)    SKIP_BUILD=1; shift ;;
    --skip-systemd)  SKIP_SYSTEMD=1; shift ;;
    --skip-backup-timer) SKIP_BACKUP_TIMER=1; shift ;;
    --help)          print_help; exit 0 ;;
    *) echo "Unknown option: $1" >&2; print_help; exit 1 ;;
  esac
done

# ----------------------------------------------------------------------
# Logging helpers
# ----------------------------------------------------------------------

log()  { printf '\033[1;36m[install]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[fatal]\033[0m %s\n' "$*" >&2; exit 1; }
ok()   { printf '\033[1;32m[ok]\033[0m %s\n' "$*"; }

# ----------------------------------------------------------------------
# Pre-flight: root, OS, tools
# ----------------------------------------------------------------------

case "$(uname -s)" in
  Linux)  OS=linux ;;
  Darwin) OS=macos ;;
  *)      die "unsupported OS: $(uname -s). Use Linux or macOS." ;;
esac

[[ "$NODE_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
  || die "--node-version must be an exact stable version such as 24.16.0"

for tool in curl git tar awk python3; do
  command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done
if [[ $SKIP_BUILD -eq 0 ]]; then
  for tool in make; do
    command -v "$tool" >/dev/null 2>&1 || die "missing native-build tool: $tool (required unless --skip-build)"
  done
  command -v c++ >/dev/null 2>&1 || die "missing C++17 compiler: c++ (required unless --skip-build)"
fi

SOURCE_ROOT=$(git rev-parse --show-toplevel 2>/dev/null) || die "run this installer from a Git checkout"
SOURCE_ROOT=$(cd "$SOURCE_ROOT" && pwd -P)

if [[ -n "$SANDBOX_ROOT" ]]; then
  [[ $OS == "linux" ]] || die "--sandbox-root is supported on Linux only"
  [[ "$SANDBOX_ROOT" == /* ]] || die "--sandbox-root must be an absolute path"
  [[ -d "$SANDBOX_ROOT" && ! -L "$SANDBOX_ROOT" ]] || die "--sandbox-root must be an existing directory, not a symlink"
  SANDBOX_ROOT=$(cd "$SANDBOX_ROOT" && pwd -P)
  [[ "$SANDBOX_ROOT" != "/" ]] || die "--sandbox-root must not be /"
  [[ $(stat -c %u "$SANDBOX_ROOT") == "$EUID" ]] || die "--sandbox-root must be owned by the current user"
  [[ $(stat -c %a "$SANDBOX_ROOT") == "700" ]] || die "--sandbox-root must have mode 0700"
  [[ -z $(find "$SANDBOX_ROOT" -mindepth 1 -maxdepth 1 -print -quit) ]] || die "--sandbox-root must be empty"

  INSTALL_ROOT="$SANDBOX_ROOT/opt/pqc-openclaw"
  STATE_DIR="$SANDBOX_ROOT/var/lib/pqc-openclaw"
  BACKUP_DIR="$SANDBOX_ROOT/var/backups/pqc-openclaw"
  CONFIG_DIR="$SANDBOX_ROOT/etc/pqc-openclaw"
  BIN_DIR="$SANDBOX_ROOT/usr/local/bin"
  SYSTEMD_UNIT_DIR="$SANDBOX_ROOT/etc/systemd/system"
  SERVICE_USER=$(id -un)
else
  if [[ $EUID -ne 0 ]]; then
    die "this script must run as root (use sudo bash scripts/install-pqc.sh)"
  fi
  BIN_DIR="/usr/local/bin"
  SYSTEMD_UNIT_DIR="/etc/systemd/system"
fi

# ----------------------------------------------------------------------
# 1. Create service user (Linux only)
# ----------------------------------------------------------------------

if [[ -z "$SANDBOX_ROOT" && $OS == "linux" ]] && ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  log "creating service user: $SERVICE_USER"
  useradd --system --home "$STATE_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi

# ----------------------------------------------------------------------
# 2. Install Node.js (idempotent: skip if already at the right version)
# ----------------------------------------------------------------------

install_node_tarball() {
  local arch tarball download_dir archive checksums expected actual
  arch="$(uname -m)"
  case "$OS-$arch" in
    linux-x86_64)   tarball="node-v${NODE_VERSION}-linux-x64" ;;
    linux-aarch64)  tarball="node-v${NODE_VERSION}-linux-arm64" ;;
    darwin-x86_64)  tarball="node-v${NODE_VERSION}-darwin-x64" ;;
    darwin-arm64)   tarball="node-v${NODE_VERSION}-darwin-arm64" ;;
    *)              die "unsupported arch: $OS-$arch" ;;
  esac
  download_dir=$(mktemp -d "${TMPDIR:-/tmp}/pqc-node.XXXXXX") \
    || die "failed to create private Node.js download directory"
  archive="$download_dir/${tarball}.tar.gz"
  checksums="$download_dir/SHASUMS256.txt"

  if ! curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/${tarball}.tar.gz" -o "$archive"; then
    rm -rf -- "$download_dir"
    die "failed to download Node.js archive"
  fi
  if ! curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/SHASUMS256.txt" -o "$checksums"; then
    rm -rf -- "$download_dir"
    die "failed to download Node.js checksum manifest"
  fi
  expected=$(awk -v file="${tarball}.tar.gz" '$2 == file { print $1 }' "$checksums")
  if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$archive" | awk '{ print $1 }')
  elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 "$archive" | awk '{ print $1 }')
  else
    rm -rf -- "$download_dir"
    die "missing SHA-256 tool: install sha256sum or shasum"
  fi
  if [[ ! "$expected" =~ ^[a-f0-9]{64}$ || "$actual" != "$expected" ]]; then
    rm -rf -- "$download_dir"
    die "Node.js archive checksum verification failed"
  fi
  if ! tar -xzf "$archive" -C /usr/local --strip-components=1; then
    rm -rf -- "$download_dir"
    die "verified Node.js archive extraction failed"
  fi
  rm -rf -- "$download_dir"
}

install_node() {
  if command -v node >/dev/null 2>&1; then
    local current
    current="$(node --version 2>/dev/null | sed 's/^v//')"
    if [[ "$current" == "$NODE_VERSION" ]]; then
      ok "node $current already installed"
      return 0
    fi
    if [[ -n "$SANDBOX_ROOT" ]]; then
      die "sandbox mode requires existing node $NODE_VERSION (found $current)"
    fi
    warn "node $current found, want $NODE_VERSION — re-installing"
  fi
  if [[ -n "$SANDBOX_ROOT" ]]; then
    die "sandbox mode requires node $NODE_VERSION in PATH"
  fi
  if command -v nvm >/dev/null 2>&1; then
    log "installing node $NODE_VERSION via nvm"
    # shellcheck disable=SC1090,SC1091
    source "$(nvm_dir 2>/dev/null || echo "$HOME/.nvm")/nvm.sh"
    nvm install "$NODE_VERSION"
    nvm use "$NODE_VERSION"
    nvm alias default "$NODE_VERSION"
  else
    log "installing node $NODE_VERSION via direct tarball (no nvm detected)"
    install_node_tarball
  fi
  command -v node >/dev/null 2>&1 || die "node install failed"
  ok "node $(node --version) installed"
}

log "step 1/6: Node.js"
install_node

# ----------------------------------------------------------------------
# 3. Install pnpm
# ----------------------------------------------------------------------

log "step 2/6: pnpm"
PNPM_VERSION=$(node -e '
  const value = require(process.argv[1]).packageManager || "";
  const match = /^pnpm@([^+]+)/.exec(value);
  if (!match) process.exit(1);
  process.stdout.write(match[1]);
' "$SOURCE_ROOT/package.json") || die "package.json does not pin packageManager to pnpm"
if ! command -v pnpm >/dev/null 2>&1; then
  [[ -z "$SANDBOX_ROOT" ]] || die "sandbox mode requires pnpm $PNPM_VERSION in PATH"
  npm install -g "pnpm@$PNPM_VERSION"
fi
CURRENT_PNPM_VERSION=$(pnpm --version)
[[ "$CURRENT_PNPM_VERSION" == "$PNPM_VERSION" ]] || die "pnpm $CURRENT_PNPM_VERSION found, require pinned $PNPM_VERSION"
ok "pnpm $CURRENT_PNPM_VERSION"

# ----------------------------------------------------------------------
# 4. Copy the fork and install dependencies
# ----------------------------------------------------------------------

log "step 3/6: install the fork to $INSTALL_ROOT"
mkdir -p "$INSTALL_ROOT"
INSTALL_ROOT=$(cd "$INSTALL_ROOT" && pwd -P)
case "$INSTALL_ROOT/" in
  "$SOURCE_ROOT/"*) die "--install-root must be outside the source checkout" ;;
esac

# Install exactly the committed tree. This includes the complete pnpm
# workspace (packages/, extensions/, patches/, pnpm-workspace.yaml, and build
# configuration) without copying .git, node_modules, ignored build output, or
# unrelated untracked files that may contain operator secrets.
if ! git -C "$SOURCE_ROOT" diff --quiet || ! git -C "$SOURCE_ROOT" diff --cached --quiet; then
  warn "source checkout has uncommitted changes; installing committed HEAD only"
fi
if [[ -z "$SANDBOX_ROOT" && "$OS" == "linux" && $SKIP_SYSTEMD -eq 0 ]]; then
  # Keep the managed install directory under the installer account.
  chown root:root "$INSTALL_ROOT" || die "failed to assign managed install directory to root"
fi
git -C "$SOURCE_ROOT" archive --format=tar HEAD | tar -xf - -C "$INSTALL_ROOT"
chmod -R u+rwX,go+rX "$INSTALL_ROOT"
if [[ -z "$SANDBOX_ROOT" && ( "$OS" != "linux" || $SKIP_SYSTEMD -ne 0 ) ]]; then
  chown -R "$SERVICE_USER" "$INSTALL_ROOT" || die "failed to assign install tree to $SERVICE_USER"
fi

log "installing operator wrappers to $BIN_DIR"
mkdir -p "$BIN_DIR"
for wrapper in healthcheck-pqc.sh backup-pqc.sh pqc-textfile-collector.sh; do
  install -m 0755 "$INSTALL_ROOT/scripts/$wrapper" "$BIN_DIR/$wrapper"
done

log "step 4/6: pnpm install"
(
  cd "$INSTALL_ROOT" || exit
  if [[ "$OS" == "linux" ]]; then
    # Program files must be readable by the unprivileged service. Keep their
    # inodes independent of the package cache across installer reruns.
    umask 022
    export pnpm_config_package_import_method=copy
  fi
  pnpm install --frozen-lockfile
) || die "pnpm install failed (lockfile drift? see CHANGELOG.md §Fixed)"

# ----------------------------------------------------------------------
# 5. Build the dist tree
# ----------------------------------------------------------------------

if [[ $SKIP_BUILD -eq 0 ]]; then
  log "step 5/6: pnpm build + native secure-memory addon"
  (
    cd "$INSTALL_ROOT" || exit
    if [[ "$OS" == "linux" ]]; then
      umask 022
    fi
    pnpm run build && pnpm run build:native
  ) || die "build failed (native addon requires python3, make, and a C++17 compiler)"
  ok "dist tree and native secure-memory addon built"
else
  log "build skipped (--skip-build)"
fi

# ----------------------------------------------------------------------
# 6. Provision a fresh file-backed wrap key
# ----------------------------------------------------------------------

mkdir -p "$STATE_DIR"
chmod 0700 "$STATE_DIR"
mkdir -p "$BACKUP_DIR"
chmod 0700 "$BACKUP_DIR"
if [[ -z "$SANDBOX_ROOT" ]]; then
  chown -R "$SERVICE_USER" "$STATE_DIR" || die "failed to assign state directory to $SERVICE_USER"
  chown -R "$SERVICE_USER" "$BACKUP_DIR" || die "failed to assign backup directory to $SERVICE_USER"
fi

keyfile="$STATE_DIR/wrap-key.b64"
key_creation=existing
if [[ $SKIP_KEYRING -eq 0 ]]; then
  log "step 6/6: wrap-key file provisioning"

  # Generate a fresh 32-byte wrap key. The generated service unit uses this
  # file directly; operators can migrate it to a platform keyring separately.
  if [[ ! -f "$keyfile" ]]; then
    # A reinstall must not manufacture a plausible replacement key for an
    # existing encrypted identity. Leave the recovery state intact.
    python3 "$INSTALL_ROOT/scripts/check-wrap-key-recovery.py" "$STATE_DIR/state/openclaw.sqlite" \
      || die "wrap key is missing while encrypted identities may exist; restore the original $keyfile"
    log "generating fresh 32-byte wrap key"
    key_creation=$(node - "$keyfile" <<'NODE'
const fs = require('node:fs');
const crypto = require('node:crypto');
try {
  fs.writeFileSync(process.argv[2], crypto.randomBytes(32).toString('base64url'), {
    flag: 'wx', mode: 0o600,
  });
  process.stdout.write('created');
} catch (error) {
  if (error.code !== 'EEXIST') throw error;
  process.stdout.write('existing');
}
NODE
    ) || die "failed to create wrap key exclusively at $keyfile"
    if [[ "$key_creation" == "created" ]]; then
      chmod 0600 "$keyfile"
      if [[ -z "$SANDBOX_ROOT" ]]; then
        chown "$SERVICE_USER" "$keyfile" || die "failed to assign wrap key to $SERVICE_USER"
      fi
      ok "live wrap key written to $keyfile"
    else
      [[ -f "$keyfile" && ! -L "$keyfile" ]] || die "unsafe wrap key path appeared at $keyfile"
      ok "wrap key file appeared concurrently at $keyfile (keeping)"
    fi
  else
    ok "wrap key file already exists at $keyfile (keeping)"
  fi

  # OS-keyring migration remains an explicit operator step because it can
  # require an interactive platform unlock prompt.
  if [[ "$OS" == "macos" || "$OS" == "linux" ]]; then
    if [[ -f "$INSTALL_ROOT/scripts/migrate-oskeyring.mjs" ]] || [[ -f "$INSTALL_ROOT/src/security/os-keyring.ts" ]]; then
      warn "automatic OS-keyring migration skipped; follow PQC-FORK.md §Wrap-key provisioning if required"
    fi
  fi
else
  log "wrap key file provisioning skipped (--skip-keyring)"
fi

# ----------------------------------------------------------------------
# 7. Provision root-owned service configuration
# ----------------------------------------------------------------------

[[ "$CONFIG_DIR" == /* ]] || die "CONFIG_DIR must be an absolute path"
[[ ! -L "$CONFIG_DIR" ]] || die "CONFIG_DIR must not be a symlink: $CONFIG_DIR"
install -d -m 0700 "$CONFIG_DIR"
ENV_FILE="$CONFIG_DIR/openclaw.env"
[[ ! -L "$ENV_FILE" ]] || die "environment file must not be a symlink: $ENV_FILE"
if [[ ! -f "$ENV_FILE" ]]; then
  GATEWAY_TOKEN=$(node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))")
  printf 'OPENCLAW_GATEWAY_TOKEN=%s\n' "$GATEWAY_TOKEN" > "$ENV_FILE"
  unset GATEWAY_TOKEN
fi
chmod 0600 "$ENV_FILE"
if [[ -z "$SANDBOX_ROOT" ]]; then
  chown root:root "$CONFIG_DIR" "$ENV_FILE" \
    || die "failed to make service configuration root-owned"
fi

# ----------------------------------------------------------------------
# 8. Install systemd unit (Linux only)
# ----------------------------------------------------------------------

systemd_available=0
if [[ $OS == "linux" && $SKIP_SYSTEMD -eq 0 ]]; then
  # Publish a complete config as the service user without overwriting an
  # existing config or relaxing the gateway's normal startup checks.
  config_init=(python3 -I - "$STATE_DIR")
  if [[ -z "$SANDBOX_ROOT" ]]; then
    config_init=(runuser -u "$SERVICE_USER" -- "${config_init[@]}")
  fi
  "${config_init[@]}" <<'PY' || die "failed to initialize the local gateway configuration"
from pathlib import Path
import os
import sys
import tempfile

state = Path(sys.argv[1])
config = state / "openclaw.json"
legacy = state / "clawdbot.json"
if not (os.path.lexists(config) or os.path.lexists(legacy)):
    fd, temp = tempfile.mkstemp(dir=state, prefix=".openclaw-install-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write('{"gateway":{"mode":"local","bind":"loopback"}}\n')
        if not os.path.lexists(legacy):
            try:
                os.link(temp, config)
            except FileExistsError:
                pass
    finally:
        os.unlink(temp)
PY

  log "rendering systemd unit"
  NODE_BIN=$(command -v node)
  [[ "$NODE_BIN" == /* ]] || die "node executable path must be absolute"
  mkdir -p "$SYSTEMD_UNIT_DIR"
  cat > "$SYSTEMD_UNIT_DIR/pqc-openclaw.service" <<EOF
# Generated by scripts/install-pqc.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ)
# Edit and 'sudo systemctl daemon-reload' to apply changes.

[Unit]
Description=PQC OpenClaw fork (post-quantum hardened)
Documentation=https://github.com/WU123-ABC-Cell/pqc-openclaw
After=network.target

[Service]
Type=simple
User=$SERVICE_USER
WorkingDirectory=$INSTALL_ROOT
Environment=OPENCLAW_STATE_DIR=$STATE_DIR
Environment=OPENCLAW_WRAP_KEY_FILE=$keyfile
EnvironmentFile=-$ENV_FILE
ExecStart=$NODE_BIN $INSTALL_ROOT/dist/index.js gateway
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$STATE_DIR
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
  ok "systemd unit rendered at $SYSTEMD_UNIT_DIR/pqc-openclaw.service"

  # Older installers put the systemd EnvironmentFile in the service-owned
  # state directory. Remove it only after the replacement unit has been
  # written. With --skip-systemd (and on macOS/manual-service deployments),
  # the installer cannot prove that no existing service still references it.
  # Never import its contents: it may contain attacker-controlled NODE_OPTIONS.
  LEGACY_ENV_FILE="$STATE_DIR/openclaw.env"
  if [[ -e "$LEGACY_ENV_FILE" || -L "$LEGACY_ENV_FILE" ]]; then
    rm -f -- "$LEGACY_ENV_FILE" || die "failed to remove unsafe legacy environment file"
    warn "removed service-owned legacy environment file after replacing the systemd unit; gateway token was rotated"
  fi

  if [[ -z "$SANDBOX_ROOT" && -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
    systemd_available=1
  fi
  if [[ $SKIP_BACKUP_TIMER -eq 0 ]]; then
    cat > "$SYSTEMD_UNIT_DIR/pqc-openclaw-backup.service" <<EOF
# Generated by scripts/install-pqc.sh. Re-run the installer to update.

[Unit]
Description=Verified backup for PQC OpenClaw
After=pqc-openclaw.service

[Service]
Type=oneshot
User=$SERVICE_USER
UMask=0077
SuccessExitStatus=2
ExecStart=$BIN_DIR/backup-pqc.sh --state-dir $STATE_DIR --backup-dir $BACKUP_DIR --healthcheck-bin $BIN_DIR/healthcheck-pqc.sh --healthcheck-skip-keyring --json
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$BACKUP_DIR
PrivateTmp=true
EOF

    cat > "$SYSTEMD_UNIT_DIR/pqc-openclaw-backup.timer" <<'EOF'
# Generated by scripts/install-pqc.sh. Re-run the installer to update.

[Unit]
Description=Daily verified backup for PQC OpenClaw

[Timer]
OnCalendar=*-*-* 03:00:00
RandomizedDelaySec=15m
Persistent=true
Unit=pqc-openclaw-backup.service

[Install]
WantedBy=timers.target
EOF
    ok "backup timer rendered at $SYSTEMD_UNIT_DIR/pqc-openclaw-backup.timer"

    if [[ -z "$SANDBOX_ROOT" ]]; then
      if [[ $systemd_available -eq 1 ]]; then
        systemctl daemon-reload || die "systemd daemon-reload failed"
        systemctl enable --now pqc-openclaw-backup.timer || die "failed to enable backup timer"
        ok "pqc-openclaw-backup.timer enabled and active"
      else
        warn "systemd or systemctl unavailable, backup timer rendered only"
      fi
    fi
  fi
fi

# ----------------------------------------------------------------------
# 9. Print next steps
# ----------------------------------------------------------------------

cat <<EOF

PQC OpenClaw installation summary
  Install root: $INSTALL_ROOT
  State dir: $STATE_DIR
  Wrapper dir: $BIN_DIR
  Node.js: $(node --version)
  pnpm: $CURRENT_PNPM_VERSION
  Gateway env: $ENV_FILE (mode 0600, token not printed)
EOF

if [[ $SKIP_BUILD -eq 1 ]]; then
  echo "  Build: skipped (--skip-build). Verify existing dist and native addon before use."
else
  echo "  Build: completed (dist and native addon)"
fi
if [[ $SKIP_KEYRING -eq 1 ]]; then
  echo "  Wrap key: skipped (--skip-keyring). Verify your key source before use."
elif [[ "$key_creation" == "created" ]]; then
  echo "  Wrap key: created $keyfile (mode 0600)"
else
  echo "  Wrap key: kept existing $keyfile. Verify its permissions."
fi

if [[ $SKIP_SYSTEMD -eq 1 || $OS != linux ]]; then
  reason="manual service management on $OS"
  if [[ $SKIP_SYSTEMD -eq 1 ]]; then
    reason="--skip-systemd"
  fi
  echo "  Systemd unit: skipped ($reason). Configure the gateway manually."
  if [[ $SKIP_BACKUP_TIMER -eq 1 ]]; then
    reason="--skip-backup-timer"
  fi
  echo "  Backup timer: skipped ($reason). Existing schedules are unchanged."
else
  echo "  Systemd unit: $SYSTEMD_UNIT_DIR/pqc-openclaw.service (rendered only)"
  if [[ $SKIP_BACKUP_TIMER -eq 1 ]]; then
    echo "  Backup timer: skipped (--skip-backup-timer). Existing schedules are unchanged."
  elif [[ $systemd_available -eq 1 ]]; then
    echo "  Backup timer: $SYSTEMD_UNIT_DIR/pqc-openclaw-backup.timer (enabled and active)"
    echo "    systemctl list-timers pqc-openclaw-backup.timer"
  else
    echo "  Backup timer: $SYSTEMD_UNIT_DIR/pqc-openclaw-backup.timer (rendered only)"
  fi
fi

if [[ -n "$SANDBOX_ROOT" ]]; then
  echo "Sandbox only. No host users or services were changed."
elif [[ $systemd_available -eq 1 && $SKIP_BUILD -eq 0 && $SKIP_KEYRING -eq 0 ]]; then
  cat <<EOF

Review the gateway unit and $ENV_FILE for service user $SERVICE_USER before starting:
  sudo systemctl daemon-reload
  sudo systemctl enable --now pqc-openclaw
  sudo journalctl -u pqc-openclaw -n 50 --no-pager
  sudo $BIN_DIR/healthcheck-pqc.sh --skip-keyring

Optional checks from $INSTALL_ROOT:
  node scripts/run-vitest.mjs run src/security/mlock-helper.test.ts
  node scripts/check-pqc-cache-timing-evidence.mjs
EOF
elif [[ $OS == linux && $SKIP_SYSTEMD -eq 0 && $systemd_available -eq 0 ]]; then
  echo "Systemd or systemctl unavailable. Check service management before startup."
fi
echo "See PQC-FORK.md and docs/USER_GUIDE.md for setup and verification."
