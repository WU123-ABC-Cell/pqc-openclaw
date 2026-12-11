#!/usr/bin/env bash
set -euo pipefail

package_tgz="$(realpath -e -- "${1:?Pass the full OpenClaw npm archive}")"
probe="$(dirname -- "$(realpath -- "${BASH_SOURCE[0]}")")/pqc-native-delete-install.mjs"
scratch="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/pqc-native-delete-install.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT

# The two independent consumers use the same archive, frozen dependency graph, and cache.
present="$scratch/with-native"
missing="$scratch/without-native"
for consumer in "$present" "$missing"; do
  mkdir -p -- "$consumer/home" "$consumer/state"
  cp -- "$probe" "$consumer/probe.mjs"
done
npm_args=(--no-audit --no-fund --cache "$scratch/npm-cache")
unset NODE_OPTIONS NODE_PATH OPENCLAW_APPLY_PATCH_NATIVE_DELETE
unset FS_SAFE_NATIVE_MODE OPENCLAW_FS_SAFE_NATIVE_MODE

run_consumer() (
  local consumer="$1"
  local availability="$2"
  cd -- "$consumer"
  export HOME="$consumer/home"
  export OPENCLAW_HOME="$HOME"
  export OPENCLAW_STATE_DIR="$consumer/state"
  export OPENCLAW_CONFIG_PATH="$OPENCLAW_STATE_DIR/openclaw.json"
  if [[ "$availability" == present ]]; then
    npm install --include=optional --package-lock "${npm_args[@]}" "$package_tgz"
  else
    cp -- "$present/package.json" "$present/package-lock.json" .
    npm ci --offline --omit=optional "${npm_args[@]}"
    cmp -- package-lock.json "$present/package-lock.json"
  fi
  node probe.mjs default "$availability"
  OPENCLAW_APPLY_PATCH_NATIVE_DELETE=1 node probe.mjs strict "$availability"
)

run_consumer "$present" present
run_consumer "$missing" missing
