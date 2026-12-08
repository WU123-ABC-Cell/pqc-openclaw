#!/usr/bin/env bash
# Usage: bash cold-linux-smoke.sh [--check-only] HOST.tgz PLUGIN.tgz MODEL.gguf EVIDENCE_DIR
set -euo pipefail

if [[ "${1:-}" != --isolated ]]; then
  exec env -i PATH="$PATH" LC_ALL=C bash "$(realpath -- "$0")" --isolated "$@"
fi
shift
check_only=false
if [[ "${1:-}" == --check-only ]]; then
  check_only=true
  shift
fi
if [[ $# -ne 4 ]]; then
  printf 'Usage: %s [--check-only] HOST.tgz PLUGIN.tgz MODEL.gguf EVIDENCE_DIR\n' "$0" >&2
  exit 2
fi

host=$(realpath -e -- "$1")
plugin=$(realpath -e -- "$2")
model=$(realpath -e -- "$3")
evidence=$(realpath -m -- "$4")
runtime_sha=9bbaac9b4f03b25bd4567d6f240936926d545e8dfe30cd1aaed7e0bec8c8eda2
runtime_url="https://github.com/WU123-ABC-Cell/pqc-openclaw/releases/download/llama-cpp-runtime-3.19.1-9bbaac9b4f03/node-llama-cpp-3.19.1-${runtime_sha}.tgz"
wasm_sha=6a30b5d83519a3b81e9be40b02b92430b1ad7e3906fc1892bdd6e76710df782e

verify_sha() {
  local actual
  actual=$(sha256sum < "$2")
  if [[ "$actual" != "$1  -" ]]; then
    printf 'SHA-256 mismatch for %s\n' "$2" >&2
    return 1
  fi
  printf 'Verified %s  %s\n' "$1" "$2"
}

test "$(uname -s)" = Linux
test "$(uname -m)" = x86_64
test "$(node --version)" = v24.16.0
test "$(npm --version)" = 11.13.0
printf 'Runtime %s, npm %s, %s\n' "$(node --version)" "$(npm --version)" "$(uname -sm)"
verify_sha 6151b1929d7f5aa3385d9ddef3393e55587c0a55de661562322bc51dfda93a04 "$model"
tar -xOf "$plugin" package/package.json | node --input-type=module -e '
  import fs from "node:fs";
  import assert from "node:assert/strict";
  const manifest = JSON.parse(fs.readFileSync(0, "utf8"));
  assert.equal(manifest.optionalDependencies["node-llama-cpp"], process.argv[1]);
' "$runtime_url"
test "$(tar -xOf "$host" package/dist/archive-parser.wasm | sha256sum)" = "$wasm_sha  -"
printf 'Rebuilt plugin manifest and packed WASM verified\n'
if "$check_only"; then
  exit 0
fi

# Require a new directory so a failed run cannot retain a prior success result.
mkdir -- "$evidence"
testdir=$(mktemp -d /tmp/pqc-llama-cold.XXXXXXXX)
trap 'rm -rf -- "$testdir"' EXIT
cd -- "$testdir"

export HOME="$testdir/home" XDG_CACHE_HOME="$testdir/xdg-cache"
export OPENCLAW_HOME="$testdir/openclaw-home" OPENCLAW_STATE_DIR="$testdir/state"
export OPENCLAW_CONFIG_PATH="$testdir/state/openclaw.json"
export OPENCLAW_BUNDLED_PLUGINS_DIR="$testdir/empty-bundled"
export NPM_CONFIG_USERCONFIG="$testdir/user.npmrc" NPM_CONFIG_GLOBALCONFIG="$testdir/global.npmrc"
touch -- "$NPM_CONFIG_USERCONFIG" "$NPM_CONFIG_GLOBALCONFIG"
export NPM_CONFIG_REGISTRY=https://registry.npmjs.org/ NPM_CONFIG_LOGLEVEL=http
mkdir -p -- "$HOME" "$OPENCLAW_HOME" "$OPENCLAW_STATE_DIR" \
  "$OPENCLAW_BUNDLED_PLUGINS_DIR" "$testdir/workspace" "$testdir/transport"
ln -s -- "$model" "$testdir/model.gguf"

printf 'Checking runtime download with a fresh npm cache\n'
NPM_CONFIG_CACHE="$testdir/transport-cache" npm pack --ignore-scripts --json \
  --pack-destination "$testdir/transport" "$runtime_url" \
  > "$evidence/npm-pack.json" 2> "$evidence/npm-pack.log"
verify_sha "$runtime_sha" "$testdir/transport/node-llama-cpp-3.19.1.tgz"

printf '%s\n' '{"name":"pqc-host-smoke","version":"1.0.0","private":true}' > package.json
printf 'Installing exact host archive with a separate fresh npm cache\n'
NPM_CONFIG_CACHE="$testdir/host-cache" npm install --no-audit --no-fund "$host" \
  > "$evidence/host-install.log" 2>&1
verify_sha "$wasm_sha" node_modules/openclaw/dist/archive-parser.wasm
node node_modules/openclaw/openclaw.mjs --version > "$evidence/host-version.txt"

cat > "$OPENCLAW_CONFIG_PATH" <<EOF
{
  "agents": {"defaults": {"workspace": "$testdir/workspace", "skipBootstrap": true,
    "model": {"primary": "llama-cpp/tiny-stories", "fallbacks": []}}},
  "tools": {"profile": "minimal", "deny": ["*"]},
  "plugins": {"allow": ["llama-cpp"], "slots": {"memory": "none"}},
  "models": {"mode": "replace", "providers": {"llama-cpp": {
    "baseUrl": "local://llama-cpp", "api": "openai-completions",
    "models": [{"id": "tiny-stories", "name": "TinyStories smoke", "reasoning": false,
      "input": ["text"], "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0},
      "contextWindow": 256, "maxTokens": 24,
      "params": {"modelPath": "$testdir/model.gguf", "contextSize": 256},
      "compat": {"supportsTools": false}}]
  }}}
}
EOF

printf 'Installing unchanged plugin archive with a separate fresh npm cache\n'
export NPM_CONFIG_CACHE="$testdir/plugin-cache"
node node_modules/openclaw/openclaw.mjs plugins install "$plugin" --force \
  > "$evidence/plugin-install.log" 2>&1
node node_modules/openclaw/openclaw.mjs plugins inspect llama-cpp --runtime --json \
  > "$evidence/plugins-inspect.json" 2> "$evidence/plugins-inspect.log"
node node_modules/openclaw/openclaw.mjs infer model run --local --model llama-cpp/tiny-stories \
  --prompt 'Once upon a time, a fox found a red ball.' --json \
  > "$evidence/inference.json" 2> "$evidence/inference.log"

node --input-type=module - "$evidence" <<'NODE' | tee "$evidence/result.json"
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
const evidence = process.argv[2];
const read = (name) => JSON.parse(fs.readFileSync(path.join(evidence, name), 'utf8'));
const {plugin, install} = read('plugins-inspect.json');
const inference = read('inference.json');
assert.equal(plugin.status, 'loaded');
assert.equal(install.source, 'archive');
assert.ok(plugin.source.startsWith(process.env.OPENCLAW_STATE_DIR + '/extensions/llama-cpp/'));
assert.equal(inference.provider, 'llama-cpp');
assert.equal(inference.transport, 'local');
assert.ok(inference.ok && inference.outputs[0].text.trim());
console.log(JSON.stringify({ok: true, cache: 'fresh per phase', provider: inference.provider,
  transport: inference.transport, output: inference.outputs[0].text}, null, 2));
NODE
