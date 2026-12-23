#!/usr/bin/env bash
# Original failures remain blocking even if the diagnostic variant passes.
set -euo pipefail
umask 077
fixture=validation/.github/scripts/macos-native
source_file=apps/shared/OpenClawKit/Tests/OpenClawKitTests/DeviceIdentityStoreTests.swift
test_file="$fixture/Tests/DeviceIdentityStoreTests.swift"
cmp "$source_file" "$test_file"
case "$1" in
  original) label=ORIGINAL ;;
  diagnostic)
    label=DIAGNOSTIC
    grep -Fq 'macro expansion #require' "$RUNNER_TEMP/ORIGINAL.log"
    grep -Fq 'macro expansion #expect' "$RUNNER_TEMP/ORIGINAL.log"
    cmp "$(dirname "$source_file")/DeviceIdentityCoordinatorTests.swift" "$fixture/Tests/DeviceIdentityCoordinatorTests.swift"
    python3 - "$test_file" <<'PY'
import sys
from pathlib import Path
path = Path(sys.argv[1])
before = """        #expect(publicKey.isValidSignature(
            #require(Self.base64UrlDecode(signature)),
            for: Data("hello".utf8)))"""
after = """        let signatureData = try #require(Self.base64UrlDecode(signature))
        #expect(publicKey.isValidSignature(signatureData, for: Data("hello".utf8)))"""
text = path.read_text()
if text.count(before) != 1:
    raise SystemExit("Unexpected test source")
path.write_text(text.replace(before, after))

coordinator = path.with_name("DeviceIdentityCoordinatorTests.swift")
lines = coordinator.read_text().splitlines(keepends=True)
if lines[31].strip() != "#expect(try Self.probeCoordinator(coordinatorURL) == SQLITE_BUSY)":
    raise SystemExit("Unexpected coordinator assertion")
lines[31] = """                let probeResult = try Self.probeCoordinator(coordinatorURL)
                #expect(probeResult == SQLITE_BUSY)
"""
coordinator.write_text("".join(lines))
PY
    echo "DIAGNOSTIC_ONLY=DeviceIdentityStoreTests.swift:476-478,DeviceIdentityCoordinatorTests.swift:32"
    ;;
  *) exit 2 ;;
esac

log="$RUNNER_TEMP/$label.log"
result=0
swift test --package-path "$fixture" --no-parallel > "$log" 2>&1 || result=$?
# Keep assertion data and key material off the public log.
python3 - "$log" <<'PY'
import re
import sys
from pathlib import Path
seen = set()
for line in Path(sys.argv[1]).read_text(errors="replace").splitlines():
    line = re.sub(r"\x1b\[[0-9;]*m", "", line)
    if re.search(r"(?:Suite |Test run with |Test ).*(?:passed|failed|skipped) after|Test run with \d+ tests|\.swift:\d+:\d+: (?:note:|error:)|^macro expansion .*error:|^error:|recorded an issue at", line):
        line = re.sub(r"[a-zA-Z0-9_+/=-]{40,}", "[redacted]", line.split("recorded an issue at")[-1].split("Expectation failed")[0])
        if line not in seen and len(seen) < 95:
            print(line[:240])
            seen.add(line)
PY
test "$result" = 0
grep -Eq 'Test run with 44 tests( in 3 suites)? passed' "$log"
if grep -Eq 'Test .* skipped|Suite .* skipped' "$log"; then exit 1; fi
echo "${label}_SWIFT_IDENTITY_SUITES_44=PASS"
