#!/usr/bin/env python3
"""
pqc-fork-e2e-install.py — end-to-end round-trip test for
scripts/install-pqc.sh. Exercise privileged preflight failures and run the
sandbox installer against a small Git fixture without touching host services.

  1. bash -n syntax check.
  2. --help renders cleanly and lists every option the docstring
     promises (catches the common bug where the usage block lists
     a flag that the case statement does not handle).
  3. Running as non-root exits with a clear, actionable error
     message naming the script and the fix (sudo bash ...).
  4. Each --skip-* flag is accepted by the case statement (catches
     the bug where a new flag is documented but the case entry
     was forgotten — we already saw this in 920b6a25f7 with
     --skip-systemd's late addition).
  5. With --help-style option-parse-only flags (no install step
     actually runs), argument parsing does not trigger any
     side effects (no files written, no users created, no
     services touched).
  6. The OS detection rejects unsupported OS strings with a clear
     error (run via a uname-mocked env that wraps uname).

  7. Final status matches the files actually provisioned for every combination
     of skip flags. Only pnpm is stubbed in the sandbox fixture.

Run from the fork repo root:
  python3 scripts/pqc-e2e/install.py
or:
  python3 scripts/pqc-e2e/install.py --script path/to/install-pqc.sh
"""
import argparse
import itertools
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path


def log(msg):
    print(f"[e2e-install] {msg}", flush=True)


def fail(msg):
    print(f"[FAIL] {msg}", file=sys.stderr, flush=True)
    sys.exit(1)


def run(*args, **kwargs):
    return subprocess.run(["bash", *args], capture_output=True, text=True, **kwargs)


def check_sandbox_summaries(script, guard):
    flags = ("--skip-build", "--skip-keyring", "--skip-systemd", "--skip-backup-timer")
    node_version = subprocess.check_output(["node", "-p", "process.versions.node"], text=True).strip()
    with tempfile.TemporaryDirectory(prefix="pqc-install-summary-") as tmp:
        repo = Path(tmp, "source")
        scripts = repo / "scripts"
        scripts.mkdir(parents=True)
        shutil.copyfile(guard, scripts / "check-wrap-key-recovery.py")
        for name in ("healthcheck-pqc.sh", "backup-pqc.sh", "pqc-textfile-collector.sh"):
            (scripts / name).touch()
        (repo / "package.json").write_text('{"packageManager":"pnpm@1.0.0"}')
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
            env.pop(name, None)
        for args in (
            ["init", "-q"],
            ["add", "."],
            ["-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture"],
        ):
            subprocess.run(["git", *args], cwd=repo, env=env, check=True)
        pnpm = Path(tmp, "pnpm")
        pnpm.write_text("""#!/bin/sh
case "$*" in
  --version) echo 1.0.0 ;;
  'install --frozen-lockfile') exit 0 ;;
  'run build') test -z "$FAIL_BUILD" || exit 1; touch built ;;
  'run build:native') touch native ;;
  *) exit 1 ;;
esac
""")
        pnpm.chmod(0o700)
        env["PATH"] = tmp + os.pathsep + env["PATH"]

        def install_to(root, options, *, fail_build=False):
            root.mkdir(mode=0o700)
            return run(
                os.path.abspath(script), "--sandbox-root", str(root),
                "--node-version", node_version, *options, cwd=repo, env={**env, "FAIL_BUILD": "1" if fail_build else ""},
            )

        failed = install_to(Path(tmp, "failed"), [], fail_build=True)
        if (failed.returncode == 0 or "build failed" not in failed.stderr
                or "installation summary" in failed.stdout):
            fail("failed build must stop before the final summary")

        for index, mask in enumerate(itertools.product((False, True), repeat=len(flags))):
            skip_build, skip_key, skip_units, skip_timer = mask
            options = [flag for flag, skip in zip(flags, mask) if skip]
            root = Path(tmp, str(index))
            result = install_to(root, options)
            if result.returncode:
                fail(f"sandbox {options} failed with exit code {result.returncode}")
            _, marker, summary = result.stdout.partition("PQC OpenClaw installation summary")
            if not marker or "Sandbox only" not in summary or any(flag not in summary for flag in options):
                fail(f"sandbox {options}: missing summary or skipped option")
            state = root / "var/lib/pqc-openclaw"
            units = root / "etc/systemd/system"
            install = root / "opt/pqc-openclaw"
            key = state / "wrap-key.b64"
            gateway = units / "pqc-openclaw.service"
            timer = units / "pqc-openclaw-backup.timer"
            checks = [
                (skip_build, [install / "built", install / "native"], "Build: ", "completed"),
                (skip_key, [key], "Wrap key: ", f"created {key}"),
                (skip_units, [gateway, state / "openclaw.json"], "Systemd unit: ", str(gateway)),
                (skip_units or skip_timer, [timer, timer.with_suffix(".service")],
                 "Backup timer: ", str(timer)),
            ]
            for skip, paths, label, value in checks:
                lines = [line.strip() for line in summary.splitlines() if line.strip().startswith(label)]
                expected = label + ("skipped" if skip else value)
                if len(lines) != 1 or not lines[0].startswith(expected):
                    fail(f"sandbox {options}: expected {expected}")
                if any(path.is_file() != (not skip) for path in paths):
                    fail(f"sandbox {options}: files disagree with {expected}")
                if skip and any(str(path) in summary for path in paths):
                    fail(f"sandbox {options}: path advertised for skipped step {label}")
                if not skip and label in ("Systemd unit: ", "Backup timer: ") and "(rendered only)" not in lines[0]:
                    fail(f"sandbox {options}: missing render-only status for {label}")
            token = (root / "etc/pqc-openclaw/openclaw.env").read_text().strip().split("=", 1)[1]
            output = result.stdout + result.stderr
            if token in output or (key.exists() and key.read_text().strip() in output):
                fail(f"sandbox {options}: secret in installer output")
            if "sudo systemctl" in output or "enabled and active" in output:
                fail(f"sandbox {options}: unexpected host activation instructions")
            if options and ("install complete" in output or "fork installed to" in output):
                fail(f"sandbox {options}: unconditional success message")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--script",
        default="scripts/install-pqc.sh",
        help="Path to install-pqc.sh",
    )
    args = parser.parse_args()

    if not os.path.isfile(args.script):
        fail(f"install-pqc.sh not found at {args.script}")

    # 0. bash -n syntax check
    log(f"0. bash -n {args.script}")
    r = subprocess.run(["bash", "-n", args.script], capture_output=True, text=True)
    if r.returncode != 0:
        fail(f"bash -n failed: {r.stderr}")

    # 1. --help clean and lists every docstring option
    log("1. --help renders and matches docstring options")
    r = run(args.script, "--help")
    if r.returncode != 0:
        fail(f"--help returned {r.returncode}: {r.stdout} {r.stderr}")
    help_text = r.stdout
    # Extract docstring USAGE block (between "USAGE" and "EXAMPLES" or end)
    usage_match = re.search(r"USAGE\s*\n(.*?)(?:\nEXAMPLES|\nREQUIREMENTS|\Z)",
                            help_text, re.DOTALL)
    if not usage_match:
        fail("--help output does not contain a USAGE block (expected 'USAGE\\n...')")
    usage_block = usage_match.group(1)
    # Each --flag in the docstring USAGE block should be implemented in
    # the case statement.
    doc_flags = set(re.findall(r"--[a-z][a-z-]+", usage_block))
    case_src = open(args.script).read()
    case_match = re.search(
        r'while \[\[ \$# -gt 0 \]\]; do\s+case "\$1" in(.*?)\s+esac\s+done',
        case_src,
        re.DOTALL,
    )
    if not case_match:
        fail("could not locate installer option parser case block")
    case_flags = set(re.findall(r"^\s*(--[a-z][a-z-]+)\)", case_match.group(1), re.MULTILINE))
    # help is special — never appears as a case branch
    doc_flags.discard("--help")
    missing = doc_flags - case_flags
    if missing:
        fail(f"docstring USAGE lists flags {missing} that the case statement does not handle")
    log(f"  {len(doc_flags)} --flag(s) in docstring, all handled by case statement: OK")

    # 2. Running as non-root fails with a clear message
    log("2. running as non-root must exit with a clear, actionable error")
    r = run(args.script)
    if r.returncode == 0:
        fail("non-root run returned 0; expected die() from EUID check")
    err = r.stderr
    if "this script must run as root" not in err or "sudo bash" not in err:
        fail(f"non-root error is not the documented actionable failure: {err}")
    if "Unknown option" in err:
        fail(f"non-root check reached the wrong failure path: {err}")
    log(f"  RC={r.returncode}, exact root/sudo guidance: OK")

    # 3. Every skip option is accepted by the case statement.
    log("3. all --skip-* options are accepted by the case statement")
    for skip_flag in ("--skip-systemd", "--skip-backup-timer", "--skip-keyring", "--skip-build"):
        # Will still fail at EUID check, but only AFTER successful case
        # parsing; if the case branch is missing, the script will emit
        # 'Unknown option' and exit 1 from a different code path. We
        # discriminate by looking for "Unknown option" in stderr.
        r = run(args.script, skip_flag)
        if "Unknown option" in (r.stderr + r.stdout):
            fail(f"{skip_flag} not handled by case (got 'Unknown option')")
        log(f"  {skip_flag}: case statement accepts it (no 'Unknown option')")

    # 4. Argument parsing must not touch the host filesystem
    log("4. argument parsing has no side effects (--help on a copy of the script in /tmp)")
    tmp = tempfile.mkdtemp(prefix="pqc-e2e-install-")
    try:
        copy = os.path.join(tmp, "install-pqc.sh")
        shutil.copyfile(args.script, copy)
        os.chmod(copy, 0o755)
        r = run(copy, "--help")
        if r.returncode != 0:
            fail(f"--help on copy returned {r.returncode}: {r.stdout} {r.stderr}")
        files = sorted(os.listdir(tmp))
        log(f"  /tmp dir after --help: {files}")
        if files != ["install-pqc.sh"]:
            fail(f"unexpected files created during --help: {files}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # 5. --install-root / --state-dir / --node-version / --service-user options
    #    must be accepted by the case statement (caught the same way as
    #    --skip-*: the case must match the flag and consume its arg).
    log("5. all value-taking options from the docstring are case-handled")
    value_flags = [
        "--install-root",
        "--state-dir",
        "--backup-dir",
        "--node-version",
        "--service-user",
        "--sandbox-root",
    ]
    for vf in value_flags:
        if vf not in case_flags:
            fail(f"{vf} not handled in case statement")
    log(f"  {len(value_flags)} value-taking flags all handled: OK")

    # 6. Unsupported OS values fail before any install action.
    log("6. unsupported OS is rejected before installation")
    fake_bin = tempfile.mkdtemp(prefix="pqc-e2e-install-bin-")
    try:
        fake_uname = os.path.join(fake_bin, "uname")
        with open(fake_uname, "w") as handle:
            handle.write("#!/usr/bin/env bash\nprintf 'Plan9\\n'\n")
        os.chmod(fake_uname, 0o755)
        env = {**os.environ, "PATH": fake_bin + os.pathsep + os.environ["PATH"]}
        r = run(args.script, env=env)
        if r.returncode == 0 or "unsupported OS: Plan9" not in r.stderr:
            fail(f"unsupported OS did not fail clearly: {r.stdout} {r.stderr}")
    finally:
        shutil.rmtree(fake_bin, ignore_errors=True)

    # 7. Direct downloads use private temporary storage and are verified
    #    against Node's SHA-256 manifest before root extraction.
    log("7. Node.js direct-download path is private and checksum-verified")
    source = open(args.script).read()
    if "/tmp/node.tar.gz" in source:
        fail("installer still uses the predictable /tmp/node.tar.gz path")
    for required in ("mktemp -d", "SHASUMS256.txt", 'actual=$(sha256sum'):
        if required not in source:
            fail(f"installer download verification is missing: {required}")
    if "EnvironmentFile=-$ENV_FILE" not in source:
        fail("systemd does not load the protected environment file variable")
    if 'CONFIG_DIR="${CONFIG_DIR:-/etc/pqc-openclaw}"' not in source:
        fail("systemd environment file is not rooted in the protected config directory")
    systemd_branch = source.index('if [[ $OS == "linux" && $SKIP_SYSTEMD -eq 0 ]]')
    rendered_unit = source.index('ok "systemd unit rendered', systemd_branch)
    legacy_removal = source.index('rm -f -- "$LEGACY_ENV_FILE"')
    next_steps = source.index("# 9. Print next steps")
    if not (systemd_branch < rendered_unit < legacy_removal < next_steps):
        fail(
            "legacy service env removal must occur only after the replacement "
            "systemd unit is rendered"
        )


    r = run(args.script, "--node-version", "24.16.0/../../attacker")
    if r.returncode == 0 or "must be an exact stable version" not in r.stderr:
        fail("installer accepted an unsafe Node.js version string")

    # Exercise the download branch with failure injection. A forged archive
    # must fail checksum verification before tar is called, and curl must only
    # receive output paths inside a mode-0700 directory.
    function_match = re.search(
        r"(install_node_tarball\(\) \{.*?\n\})\n\ninstall_node\(\)", source, re.DOTALL
    )
    if not function_match:
        fail("could not isolate install_node_tarball for failure injection")
    log("7b. checksum mismatch blocks extraction in a private download directory")
    with tempfile.TemporaryDirectory(prefix="pqc-e2e-node-bin-") as fake_bin, \
         tempfile.TemporaryDirectory(prefix="pqc-e2e-node-log-") as log_dir:
        mode_log = os.path.join(log_dir, "modes")
        tar_log = os.path.join(log_dir, "tar-called")
        driver = os.path.join(log_dir, "download-driver.sh")
        with open(driver, "w") as handle:
            handle.write("#!/usr/bin/env bash\nset -euo pipefail\ndie() { echo \"$*\" >&2; exit 1; }\nOS=linux\nNODE_VERSION=24.16.0\n")
            handle.write(function_match.group(1))
            handle.write("\ninstall_node_tarball\n")
        fake_curl = os.path.join(fake_bin, "curl")
        with open(fake_curl, "w") as handle:
            handle.write(
                "#!/usr/bin/env bash\n"
                "out=''\n"
                "while [ \"$#\" -gt 0 ]; do\n"
                "  case \"$1\" in -o) out=$2; shift 2 ;; *) shift ;; esac\n"
                "done\n"
                "stat -c %a \"$(dirname \"$out\")\" >> \"$PQC_TEST_MODE_LOG\"\n"
                "case \"$out\" in\n"
                "  */SHASUMS256.txt) printf '%064d  node-v24.16.0-linux-x64.tar.gz\\n' 0 > \"$out\" ;;\n"
                "  *) printf 'tampered-node-archive' > \"$out\" ;;\n"
                "esac\n"
            )
        fake_tar = os.path.join(fake_bin, "tar")
        with open(fake_tar, "w") as handle:
            handle.write(
                "#!/usr/bin/env bash\n"
                "printf 'called\\n' >> \"$PQC_TEST_TAR_LOG\"\n"
                "exit 99\n"
            )
        for executable in (driver, fake_curl, fake_tar):
            os.chmod(executable, 0o755)
        env = {
            **os.environ,
            "PATH": fake_bin + os.pathsep + os.environ["PATH"],
            "PQC_TEST_MODE_LOG": mode_log,
            "PQC_TEST_TAR_LOG": tar_log,
        }
        r = run(driver, env=env)
        if r.returncode == 0 or "checksum verification failed" not in r.stderr:
            fail(f"checksum mismatch did not fail closed: {r.stdout} {r.stderr}")
        if os.path.exists(tar_log):
            fail("tar was invoked for a checksum-mismatched Node.js archive")
        modes = open(mode_log).read().splitlines() if os.path.isfile(mode_log) else []
        if modes != ["700", "700"]:
            fail(f"Node.js downloads did not stay in a private mode-0700 directory: {modes}")

    # 8. Documented exit behavior: help exits 0; non-root exits 1.
    log("8. --help exits 0, missing-required-sudo exits non-zero")
    r = run(args.script, "--help")
    if r.returncode != 0:
        fail(f"--help should exit 0, got {r.returncode}")
    r = run(args.script)
    if r.returncode == 0:
        fail("bare invocation should exit non-zero (no sudo)")
    log("  exit code semantics: OK")

    # 9. The reinstall guard inspects the complete identity population before
    # the installer is allowed to create a missing fallback key.
    log("9. missing-key recovery guard refuses encrypted identities")
    guard = os.path.join(os.path.dirname(args.script), "check-wrap-key-recovery.py")
    if not os.path.isfile(guard) or (
        '"$INSTALL_ROOT/scripts/check-wrap-key-recovery.py"' not in source
    ):
        fail("installer does not invoke the missing-key recovery guard")
    with tempfile.TemporaryDirectory(prefix="pqc-e2e-key-recovery-") as state_dir:
        db_path = os.path.join(state_dir, "openclaw.sqlite")

        def check_guard(path=db_path):
            return subprocess.run(
                [sys.executable, guard, path], capture_output=True, text=True
            )

        alias_dir = os.path.join(state_dir, "state-alias")
        os.symlink(state_dir, alias_dir)
        alias_db_path = os.path.join(alias_dir, "openclaw.sqlite")
        if check_guard(alias_db_path).returncode != 0 or os.path.exists(db_path):
            fail("resolved state alias with no database must permit key creation")
        if check_guard().returncode != 0 or os.path.exists(db_path):
            fail("fresh state must permit key creation without creating a database")
        with sqlite3.connect(db_path) as database:
            database.execute(
                "CREATE TABLE device_identities (identity_key TEXT, "
                "mldsa_private_key_wrapped BLOB, mldsa_private_key_wrap_key_id TEXT)"
            )
            database.execute("INSERT INTO device_identities VALUES ('primary', NULL, NULL)")
        if check_guard().returncode != 0:
            fail("plaintext-only state should permit a new wrapping key")
        with sqlite3.connect(db_path) as database:
            database.execute(
                "INSERT INTO device_identities VALUES ('secondary', x'01', 'old-key')"
            )
        denied = check_guard()
        if denied.returncode == 0 or "restore their original wrap key" not in denied.stderr:
            fail(f"wrapped non-primary identity did not block a new key: {denied.stderr}")
        if check_guard(alias_db_path).returncode == 0:
            fail("resolved alias must not hide a wrapped non-primary identity")
        if os.path.exists(os.path.join(state_dir, "wrap-key.b64")):
            fail("recovery guard created a replacement key")
        with open(db_path, "wb") as database:
            database.write(b"not a SQLite database")
        if check_guard().returncode == 0:
            fail("uninspectable state database must fail closed")
        os.unlink(db_path)
        with sqlite3.connect(db_path) as database:
            database.execute(
                "CREATE TABLE device_identities (identity_key TEXT, device_id TEXT, "
                "public_key_pem TEXT, private_key_pem TEXT, created_at_ms INTEGER, "
                "updated_at_ms INTEGER)"
            )
        if check_guard().returncode != 0:
            fail("recognized plaintext six-column state must permit a key")
        os.unlink(db_path)
        os.symlink(os.path.join(state_dir, "missing-target.sqlite"), db_path)
        if check_guard().returncode == 0:
            fail("dangling database symlink must block key creation")
        parent_path = os.path.join(state_dir, "state")
        os.symlink(os.path.join(state_dir, "missing-mounted-state"), parent_path)
        parent_guard = subprocess.run(
            [sys.executable, guard, os.path.join(parent_path, "openclaw.sqlite")],
            capture_output=True, text=True,
        )
        if parent_guard.returncode == 0:
            fail("dangling database parent symlink must block key creation")

        node_match = re.search(
            r"key_creation=\$\(node - \"\$keyfile\" <<'NODE'\n(.*?)\nNODE",
            source,
            re.DOTALL,
        )
        if not node_match:
            fail("installer does not use exclusive Node key creation")
        key_path = os.path.join(state_dir, "wrap-key.b64")

        def create_key():
            return subprocess.run(
                ["node", "-", key_path], input=node_match.group(1),
                capture_output=True, text=True,
            )

        created = create_key()
        if created.returncode != 0 or created.stdout != "created":
            fail(f"exclusive key creation failed: {created.stderr}")
        with open(key_path, "rb") as key_file:
            original_key = key_file.read()
        raced = create_key()
        with open(key_path, "rb") as key_file:
            retained_key = key_file.read()
        if raced.returncode != 0 or raced.stdout != "existing" or retained_key != original_key:
            fail("installer overwrote an existing concurrently provisioned wrap key")

    if sys.platform.startswith("linux"):
        log("10. compare sandbox output and files for all 16 skip combinations")
        check_sandbox_summaries(args.script, guard)

    log("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
