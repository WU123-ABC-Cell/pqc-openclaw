import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { once } from "node:events";
import fs from "node:fs";
import { createRequire } from "node:module";
import net from "node:net";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { setTimeout as delay } from "node:timers/promises";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";

const root = fs.realpathSync(process.argv[2]);
assert.equal(process.platform + "/" + process.arch, "win32/x64");
assert.match(path.basename(root), /^pqc-windows-install-[a-z0-9]+$/i);
const packagePath = fs.realpathSync(process.argv[3]);
const sri = "sha512-" + createHash("sha512").update(fs.readFileSync(packagePath)).digest("base64");
const lock = JSON.parse(fs.readFileSync(path.join(root, "package-lock.json"), "utf8"));
assert.equal(lock.packages["node_modules/openclaw"].integrity, sri);
const product = path.join(root, "node_modules", "openclaw");
const cli = path.join(product, "openclaw.mjs");
const buildInfo = JSON.parse(
  fs.readFileSync(path.join(product, "dist", "build-info.json"), "utf8"),
);
assert.match(process.env.PQC_SOURCE_SHA ?? "", /^[a-f0-9]{40}$/);
assert.equal(buildInfo.commit, process.env.PQC_SOURCE_SHA);
console.log("INSTALLED_PRODUCT_SHA=" + buildInfo.commit);
assert.equal(fs.statSync(cli).isFile(), true);
const requireFromProduct = createRequire(path.join(product, "package.json"));
const permissionEntry = requireFromProduct.resolve("@openclaw/fs-safe/permissions");
const safeDist = path.dirname(permissionEntry);
assert.equal(
  JSON.parse(fs.readFileSync(path.join(safeDist, "..", "package.json"), "utf8")).version,
  "0.12.0",
);
const { readOwnerAndDacl } = await import(pathToFileURL(permissionEntry));
assert.equal(readOwnerAndDacl(root).status, "supported");
const scratch = fs.mkdtempSync(path.join(root, "identity-smoke-"));
const state = path.join(scratch, "state");
const tmp = path.join(scratch, "temp");
fs.mkdirSync(tmp);
fs.mkdirSync(state);
const config = path.join(state, "openclaw.json");
const wrapKey = path.join(state, "wrap-key.b64");
const identityDb = path.join(state, "state", "openclaw.sqlite");
fs.writeFileSync(
  config,
  JSON.stringify({
    gateway: { mode: "local", auth: { mode: "token" }, controlUi: { enabled: false } },
  }),
  { flag: "wx" },
);
const digest = (p) => createHash("sha256").update(fs.readFileSync(p)).digest("hex");
const nativePackage = "@openclaw/fs-safe-win32-x64-msvc";
const nativeEntry = createRequire(path.join(product, "dist", "index.js")).resolve(nativePackage);
assert.equal(path.basename(nativeEntry), "fs-safe-native.node");
const nativeRoot = path.dirname(nativeEntry);
const nativeKey = path.relative(root, nativeRoot).split(path.sep).join("/");
assert.match(nativeKey, /^node_modules\//);
assert.equal(
  JSON.parse(fs.readFileSync(path.join(nativeRoot, "package.json"), "utf8")).version,
  "0.12.0",
);
assert.equal(
  lock.packages[nativeKey]?.integrity,
  "sha512-hI+0jj3uwl6iWlOLu6bYAfaUzYwITIeM8z5P38mY59vnVppduBHyomKwsuO/aW6xsNKwR9rDH/FrsLbiTyZW/A==",
);
assert.equal(
  digest(nativeEntry),
  "9b8946fd4217a0e34f2a1e0e4c84ac979d4ab2514baf6d048a328f709dd5e96a",
);
console.log("INSTALLED_MATCHING_WINDOWS_NATIVE_OPTIONAL_PACKAGE=PASS");
const exec = promisify(execFile);
const token = randomBytes(32).toString("base64url");
const systemVars =
  /^(Path|SystemRoot|ComSpec|windir|ProgramData|PATHEXT|USERNAME|OS|PROCESSOR_ARCHITECTURE|NUMBER_OF_PROCESSORS|LANG|LC_ALL)$/i;
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => systemVars.test(k)));
Object.assign(env, {
  HOME: root,
  USERPROFILE: root,
  APPDATA: tmp,
  LOCALAPPDATA: tmp,
  TEMP: tmp,
  TMP: tmp,
  TMPDIR: tmp,
  NODE_DISABLE_COMPILE_CACHE: "1",
  OPENCLAW_HOME: root,
  OPENCLAW_STATE_DIR: state,
  OPENCLAW_CONFIG_PATH: config,
  OPENCLAW_GATEWAY_TOKEN: token,
  OPENCLAW_DISABLE_BONJOUR: "1",
  OPENCLAW_SKIP_CHANNELS: "1",
  OPENCLAW_SKIP_CRON: "1",
  NO_PROXY: "127.0.0.1,localhost",
});

async function withGateway(work, gatewayEnv = env) {
  const reserve = net.createServer().listen(0, "127.0.0.1");
  await once(reserve, "listening");
  const port = String(reserve.address().port);
  await new Promise((resolve, reject) => {
    reserve.close((e) => (e ? reject(e) : resolve()));
  });
  const child = spawn(
    process.execPath,
    [cli, "gateway", "run", "--bind", "loopback", "--port", port],
    { cwd: root, env: gatewayEnv, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] },
  );
  const closed = once(child, "close");
  let output = "";
  const preserve = (chunk) => {
    output = (output + String(chunk)).slice(-12000);
  };
  child.stdout.on("data", preserve);
  child.stderr.on("data", preserve);
  const invoke = (parts) =>
    exec(
      process.execPath,
      [cli, "gateway", ...parts, "--port", port, "--timeout", "6500", "--json"],
      { cwd: root, env: gatewayEnv, windowsHide: true, timeout: 25000, maxBuffer: 1024 * 1024 },
    );
  const redact = (s) => String(s ?? "").replaceAll(token, "[REDACTED]");
  try {
    const deadline = Date.now() + 120000;
    let health;
    let lastError;
    while (Date.now() < deadline && child.exitCode === null) {
      if (!/listening|gateway.*ready/i.test(output)) {
        await delay(500);
        continue;
      }
      try {
        health = JSON.parse((await invoke(["health"])).stdout);
        if (health.ok === true) {
          break;
        }
      } catch (error) {
        lastError = error;
      }
      await delay(500);
    }
    if (health?.ok !== true) {
      throw new Error(
        redact([lastError?.stderr, lastError?.stdout, output].filter(Boolean).join("\n")),
      );
    }
    await work(async () => {
      try {
        return {
          ok: true,
          identity: JSON.parse((await invoke(["call", "gateway.identity.get"])).stdout),
        };
      } catch (error) {
        return {
          ok: false,
          details: redact([error.message, error.stderr, error.stdout, output].join("\n")),
        };
      }
    });
  } finally {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill();
    }
    await closed;
  }
}
function validateIdentity(result) {
  if (!result.ok) {
    throw new Error(result.details);
  }
  const { deviceId, publicKey } = result.identity;
  assert.match(deviceId, /^[a-f0-9]{64}$/);
  assert.equal(Buffer.from(publicKey, "base64url").length, 1952);
  return { deviceId, publicKey };
}
let initial;
assert.equal(fs.existsSync(wrapKey), false);
await withGateway(async (callIdentity) => {
  initial = validateIdentity(await callIdentity());
});
console.log("INSTALLED_GATEWAY_HEALTH_AND_FIRST_ML_DSA_IDENTITY=PASS");
assert.equal(fs.statSync(identityDb).isFile(), true);
assert.equal(fs.statSync(wrapKey).isFile(), true);
assert.equal(readOwnerAndDacl(wrapKey).status, "supported");
const keyDigest = digest(wrapKey);
async function readIdentityInNewCli(nativeMode, stateEnv = env) {
  const childEnv = { ...stateEnv };
  if (nativeMode) {
    childEnv.FS_SAFE_NATIVE_MODE = nativeMode;
  }
  try {
    const result = await exec(process.execPath, [cli, "node", "identity", "--json"], {
      env: childEnv,
      cwd: root,
      windowsHide: true,
      timeout: 45000,
      maxBuffer: 1024 * 1024,
    });
    return { ok: true, identity: JSON.parse(result.stdout) };
  } catch (error) {
    return {
      ok: false,
      details: [error.message, error.stderr, error.stdout]
        .join("\n")
        .replaceAll(token, "[REDACTED]"),
    };
  }
}
assert.deepEqual(validateIdentity(await readIdentityInNewCli(undefined)), initial);
assert.equal(digest(wrapKey), keyDigest);
console.log("INSTALLED_NEW_CLI_PROCESS_IDENTITY_AND_KEY_RELOAD=PASS");
{
  const result = await readIdentityInNewCli("off");
  assert.equal(result.ok, false);
  if (
    !/Refusing wrapping-key path under unsafe Windows ancestor|helper-unavailable|Windows owner and DACL facts require the matching optional native platform package/i.test(
      result.details,
    )
  ) {
    throw new Error(result.details);
  }
  assert.equal(digest(wrapKey), keyDigest);
  console.log("INSTALLED_CLI_NATIVE_OFF_REFUSES_IDENTITY_WITHOUT_KEY_CHANGE=PASS");
}

function isolatedEnv(stateDir) {
  return {
    ...env,
    OPENCLAW_STATE_DIR: stateDir,
    OPENCLAW_CONFIG_PATH: path.join(stateDir, "openclaw.json"),
  };
}

function junction(link, target) {
  fs.symlinkSync(target, link, "junction");
  assert.equal(fs.lstatSync(link).isSymbolicLink(), true);
  assert.equal(fs.realpathSync.native(link), fs.realpathSync.native(target));
}

// Exercise a create-capable entry point, never count a network failure or timeout as refusal.
async function expectCreationRefused(childEnv, reason) {
  const listener = net.createServer((socket) => socket.destroy()).listen(0, "127.0.0.1");
  await once(listener, "listening");
  try {
    const port = String(listener.address().port);
    await assert.rejects(
      exec(process.execPath, [cli, "node", "run", "--host", "127.0.0.1", "--port", port], {
        env: childEnv,
        cwd: root,
        windowsHide: true,
        timeout: 60000,
        maxBuffer: 1024 * 1024,
      }),
      (error) => {
        assert.equal(error.code, 1);
        assert.equal(error.killed, false);
        assert.match(
          [error.stderr, error.stdout].join("\n").replaceAll(token, "[REDACTED]"),
          reason,
        );
        return true;
      },
    );
  } finally {
    listener.close();
  }
}

// Resolve the actual export in this pinned installed bundle; fail if it is absent or ambiguous.
async function installedWrappingResolver() {
  const dist = path.join(product, "dist");
  const matches = [];
  for (const name of fs.readdirSync(dist).filter((file) => /^device-identity-.*\.js$/.test(file))) {
    const entry = path.join(dist, name);
    const source = fs.readFileSync(entry, "utf8");
    if (!source.includes("function resolveDeviceIdentityWrappingOptions(")) {
      continue;
    }
    const mod = await import(pathToFileURL(entry));
    for (const fn of Object.values(mod)) {
      if (typeof fn === "function" && fn.name === "resolveDeviceIdentityWrappingOptions") {
        matches.push(fn);
      }
    }
  }
  assert.equal(matches.length, 1);
  return matches[0];
}

async function checkJunctions() {
  const alias = path.join(scratch, "key-root-alias");
  junction(alias, state);
  const refused = await readIdentityInNewCli(undefined, isolatedEnv(alias));
  assert.equal(refused.ok, false);
  assert.match(refused.details, /Refusing unsafe wrapping-key directory path/);
  assert.equal(digest(wrapKey), keyDigest);
  assert.deepEqual(validateIdentity(await readIdentityInNewCli()), initial);
  console.log("KEY_ROOT_JUNCTION_REFUSED_ORIGINAL_INTACT=PASS");

  const owner = path.join(scratch, "junction-owner");
  const dbLink = path.join(owner, "state");
  const target = path.join(scratch, "junction-target");
  const parked = path.join(scratch, "junction-offline");
  const key = path.join(owner, "wrap-key.b64");
  const held = path.join(owner, "key-offline");
  const childEnv = isolatedEnv(owner);
  fs.mkdirSync(owner);
  fs.mkdirSync(target);
  fs.copyFileSync(config, childEnv.OPENCLAW_CONFIG_PATH, fs.constants.COPYFILE_EXCL);
  junction(dbLink, target);
  let expected;
  await withGateway(async (callIdentity) => {
    expected = validateIdentity(await callIdentity());
  }, childEnv);
  const dbName = "openclaw.sqlite";
  assert.equal(fs.statSync(path.join(target, dbName)).isFile(), true);
  assert.equal(fs.realpathSync.native(dbLink), fs.realpathSync.native(target));
  const before = digest(key);
  assert.deepEqual(validateIdentity(await readIdentityInNewCli(undefined, childEnv)), expected);
  console.log("DB_JUNCTION_FIRST_CREATE_AND_RELOAD=PASS");

  fs.renameSync(key, held);
  await expectCreationRefused(childEnv, /encrypted identities already exist/);
  assert.equal(fs.lstatSync(key, { throwIfNoEntry: false }), undefined);
  assert.equal(digest(held), before);
  console.log("DB_JUNCTION_LOST_KEY_NO_REPLACEMENT=PASS");

  fs.renameSync(target, parked);
  assert.equal(fs.lstatSync(dbLink).isSymbolicLink(), true);
  assert.throws(() => fs.realpathSync.native(dbLink), { code: "ENOENT" });
  const parkedDigest = digest(path.join(parked, dbName));
  // Config initialization fails before the CLI can reach identity creation. Require the
  // fatal reason for this exact path, not just a health warning or any ENOENT.
  const fatal = "[openclaw] Reason: ENOENT: no such file or directory, mkdir '" + dbLink + "'";
  await expectCreationRefused(childEnv, new RegExp("^" + RegExp.escape(fatal) + "$", "m"));
  assert.equal(fs.lstatSync(key, { throwIfNoEntry: false }), undefined);
  assert.equal(fs.lstatSync(target, { throwIfNoEntry: false }), undefined);
  console.log("DANGLING_DB_JUNCTION_CLI_REJECTED_EXACT_PATH=PASS");

  // Exercise the key-creation guard independently of the earlier config refusal.
  const resolveWrapping = await installedWrappingResolver();
  const options = { env: childEnv, path: path.join(dbLink, dbName) };
  assert.throws(
    () => resolveWrapping(options, true),
    (error) => {
      assert.match(error.message, /existing state could not be inspected/);
      assert.equal(
        error.cause?.message,
        "state database path contains an unresolved symbolic link",
      );
      return true;
    },
  );
  for (const absent of [key, target]) {
    assert.equal(fs.lstatSync(absent, { throwIfNoEntry: false }), undefined);
  }
  assert.equal(fs.lstatSync(dbLink).isSymbolicLink(), true);
  assert.equal(digest(path.join(parked, dbName)), parkedDigest);
  assert.equal(digest(held), before);
  console.log("DANGLING_DB_JUNCTION_NO_KEY_OR_DATABASE_CREATED=PASS");

  fs.renameSync(parked, target);
  assert.throws(() => resolveWrapping(options, true), /encrypted identities already exist/);
  assert.equal(fs.lstatSync(key, { throwIfNoEntry: false }), undefined);
  fs.renameSync(held, key);
  assert.deepEqual(validateIdentity(await readIdentityInNewCli(undefined, childEnv)), expected);
  assert.equal(digest(key), before);
  console.log("DB_JUNCTION_RESTORED_SAME_IDENTITY_AND_KEY=PASS");
}
async function checkLegacyRetirement() {
  const owner = fs.mkdtempSync(path.join(scratch, "retirement-"));
  const childEnv = isolatedEnv(owner);
  const dbPath = path.join(owner, "state", "openclaw.sqlite");
  const keyPath = path.join(owner, "wrap-key.b64");
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ type: "spki", format: "der" }).subarray(-32);
  const oldId = createHash("sha256").update(raw).digest("hex");
  fs.mkdirSync(path.dirname(dbPath));
  const legacy = new DatabaseSync(dbPath);
  try {
    legacy.exec(`
      CREATE TABLE device_identities (
        identity_key TEXT NOT NULL PRIMARY KEY,
        device_id TEXT NOT NULL,
        public_key_pem TEXT NOT NULL,
        private_key_pem TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX idx_device_identities_device
        ON device_identities(device_id, updated_at_ms DESC);
    `);
    legacy
      .prepare("INSERT INTO device_identities VALUES ('primary', ?, ?, ?, ?, ?)")
      .run(
        oldId,
        publicKey.export({ type: "spki", format: "pem" }),
        privateKey.export({ type: "pkcs8", format: "pem" }),
        1700000000000,
        1700000000000,
      );
  } finally {
    legacy.close();
  }

  async function doctor(mode, step) {
    const args = [cli, "doctor", "--retire-legacy-device", mode];
    // A failed exec can contain captured CLI output. Never forward it to the job log.
    const result = await exec(process.execPath, args, {
      env: childEnv,
      cwd: root,
      windowsHide: true,
      timeout: 90000,
    }).catch(() => {
      throw new Error("Installed Doctor failed during " + step);
    });
    const text = result.stdout + result.stderr;
    assert(!text.includes("PRIVATE KEY"));
    return text;
  }

  const original = digest(dbPath);
  const inspection = await doctor("inspect", "read-only inspection");
  assert(inspection.includes(oldId));
  assert.equal(digest(dbPath), original);
  assert.equal(fs.existsSync(keyPath), false);
  console.log("LEGACY_V0_INSPECTION_PRESERVES_DATABASE=PASS");

  const retirement = await doctor(oldId, "confirmed retirement");
  assert(retirement.includes("Archived " + oldId));
  const first = validateIdentity(await readIdentityInNewCli(undefined, childEnv));
  assert.notEqual(first.deviceId, oldId);
  assert(retirement.includes(first.deviceId));
  const keyHash = digest(keyPath);
  const after = await doctor("inspect", "archive verification");
  assert(after.includes("Verified encrypted archive for " + oldId));
  assert(after.includes(first.deviceId));
  const current = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const rows = current
      .prepare("SELECT legacy_device_id, replacement_device_id FROM retired_device_identities")
      .all();
    assert.equal(rows.length, 1);
    assert.equal(rows[0].legacy_device_id, oldId);
    assert.equal(rows[0].replacement_device_id, first.deviceId);
  } finally {
    current.close();
  }
  assert.deepEqual(validateIdentity(await readIdentityInNewCli(undefined, childEnv)), first);
  assert.equal(digest(keyPath), keyHash);
  console.log("LEGACY_V0_ENCRYPTED_ARCHIVE_AND_FRESH_IDENTITY_RELOAD=PASS");
}

try {
  await checkJunctions();
  await checkLegacyRetirement();
} catch (error) {
  // Let the administrator verify independent ACL evidence before failing the job.
  console.error(String(error.stack ?? error).replaceAll(token, "[REDACTED]"));
  process.exitCode = 12;
}
