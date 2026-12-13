#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# M4-I3 next-target security baseline gate.
#
# Host only. Runs the assembler self-test, assembles a synthetic baseline and
# checks the schema, security parsing, digest identifiers, HMAC availability,
# OTA layout, artifact hashes, completeness and MAC redaction. The tool must
# have no board, flash or eFuse write path.
#
# Run from host/: ./check_m4_target_baseline.sh

set -u

REPO=$(cd "$(dirname "$0")/.." && pwd)
TOOL="$REPO/tools/m4_target_baseline.py"

fail=0
pass() { printf 'PASS  %s\n' "$1"; }
bad()  { printf 'FAIL  %s\n' "$1"; fail=1; }

if python3 "$TOOL" selftest >/tmp/target-baseline-selftest.out 2>&1; then
    pass "the target baseline assembler self-test passes"
else
    bad "the target baseline assembler self-test"
    cat /tmp/target-baseline-selftest.out
fi

# The tool assembles saved captures. It must never gain a board or write path.
if grep -nE 'write_flash|espefuse\.py|esp_efuse_|burn_key|esp_partition_write|esp_partition_erase|esp_ota_' \
        "$TOOL"; then
    bad "the baseline tool has no board, eFuse or flash write path"
else
    pass "the baseline tool has no board, eFuse or flash write path"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/security-info.txt" <<'EOF'
Security Information:
=====================
Flags: 0x000000f5 (0b11110101)
Key Purposes: (9, 0, 8, 0, 0, 0, 12)
  BLOCK_KEY0 - SECURE_BOOT_DIGEST0
  BLOCK_KEY1 - USER/EMPTY
  BLOCK_KEY2 - HMAC_UP
Secure Boot: Enabled
Flash Encryption: Disabled
SPI Boot Crypt Count (SPI_BOOT_CRYPT_CNT): 0x0
JTAG: Permanently Disabled
EOF

cat > "$TMP/key-digests.json" <<'EOF'
{"BLOCK_KEY0": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}
EOF

python3 - "$TMP/partition-table.bin" <<'PY'
import struct, sys
P = struct.Struct("<HBBII16sI")
rows = [
    ("nvs", 0x01, 0x02, 0x11000, 0x4000),
    ("otadata", 0x01, 0x00, 0x15000, 0x2000),
    ("ota_0", 0x00, 0x10, 0x20000, 0x300000),
    ("ota_1", 0x00, 0x11, 0x320000, 0x300000),
]
body = b"".join(P.pack(0x50AA, t, s, o, z, n.encode(), 0) for n, t, s, o, z in rows)
open(sys.argv[1], "wb").write(body)
PY

printf 'synthetic app image\n' > "$TMP/app.bin"
cat > "$TMP/build-check.json" <<'EOF'
{"idf_version": "v5.4.4", "idf_commit": "abc123", "compiler": "cc",
 "hardware_execution": "not_run"}
EOF

python3 "$TOOL" assemble --board-tag board-next --date 2026-12-12 \
    --security-info "$TMP/security-info.txt" \
    --key-digests "$TMP/key-digests.json" \
    --secure-download-mode disabled \
    --root-profile ROOT_QUAL_EPHEMERAL \
    --hmac-root-digest-sha256 1111111111111111111111111111111111111111111111111111111111111111 \
    --partition-table "$TMP/partition-table.bin" \
    --app "$TMP/app.bin" --build-record "$TMP/build-check.json" \
    --chip-revision v0.2 --flash-size 16MB \
    --out "$TMP/baseline.json" >/tmp/target-baseline-assemble.out 2>&1
rc=$?
if [ "$rc" -eq 0 ]; then
    pass "a complete synthetic baseline assembles"
else
    bad "a complete synthetic baseline assembles (exit $rc)"
    cat /tmp/target-baseline-assemble.out
fi

if python3 - "$TMP/baseline.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["schema"] == "m4-target-security-baseline/v1"
assert d["mac"] == "REDACTED"
assert d["security"]["secure_boot"] == "enabled"
assert d["security"]["flash_encryption"] == "disabled"
assert d["security"]["secure_download_mode"] == "disabled"
assert d["security"]["jtag"] == "permanently disabled"
assert d["efuse"]["key_purposes"]["BLOCK_KEY0"] == "SECURE_BOOT_DIGEST0"
assert d["efuse"]["hmac"]["available"] is True
assert d["efuse"]["enrolled_digests"][0]["digest_sha256_of_digest"]
assert d["ota"]["otadata"]["offset"] == 0x15000
assert len(d["ota"]["app_slots"]) == 2
assert d["ota"]["has_factory"] is False
assert d["artifacts"]["app_sha256"]
assert d["artifacts"]["idf_version"] == "v5.4.4"
assert d["root_profile"]["declared"] == "ROOT_QUAL_EPHEMERAL"
assert d["root_profile"]["consistent"] is True
assert d["root_profile"]["hmac_root_digest_sha256"] == "11" * 32
assert d["domain_separation"]["distinct"] is True
assert d["completeness"]["complete"] is True
PY
then
    pass "the baseline records security, eFuse, OTA and artifact state"
else
    bad "the baseline records security, eFuse, OTA and artifact state"
fi

# Incomplete captures must be marked incomplete, not silently accepted.
python3 "$TOOL" assemble --board-tag board-next \
    --security-info "$TMP/security-info.txt" \
    --out "$TMP/incomplete.json" >/dev/null 2>&1
if python3 - "$TMP/incomplete.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["completeness"]["complete"] is False
missing = " ".join(d["completeness"]["missing"])
assert "partition table" in missing
assert "application hash" in missing
assert "root profile" in missing
PY
then
    pass "an incomplete capture is marked incomplete"
else
    bad "an incomplete capture is marked incomplete"
fi

# A MAC in an input must never reach the output.
printf 'Secure Boot: Disabled\nnotes: 02:00:00:00:00:0a\n' > "$TMP/mac.txt"
python3 "$TOOL" assemble --board-tag board-next \
    --security-info "$TMP/mac.txt" --out "$TMP/mac.json" >/dev/null 2>&1
if grep -q '02:00:00:00:00:0a' "$TMP/mac.json"; then
    bad "a MAC in an input is redacted"
else
    pass "a MAC in an input is redacted"
fi

# Root profiles must refuse an inconsistent declaration.
if python3 "$TOOL" assemble --board-tag board-next \
    --security-info "$TMP/security-info.txt" \
    --secure-download-mode disabled \
    --root-profile ROOT_PROD \
    --hmac-root-digest-sha256 2222222222222222222222222222222222222222222222222222222222222222 \
    --out "$TMP/prod-no-ceremony.json" >/dev/null 2>&1; then
    bad "ROOT_PROD without a ceremony id is refused"
else
    pass "ROOT_PROD without a ceremony id is refused"
fi

if python3 "$TOOL" assemble --board-tag board-next \
    --security-info "$TMP/security-info.txt" \
    --secure-download-mode disabled \
    --root-profile ROOT_KAT_PUBLIC \
    --hmac-root-digest-sha256 2222222222222222222222222222222222222222222222222222222222222222 \
    --out "$TMP/wrong-public.json" >/dev/null 2>&1; then
    bad "a non-public root cannot claim the public KAT profile"
else
    pass "a non-public root cannot claim the public KAT profile"
fi

cat > "$TMP/provisioning-prod.json" <<'EOF'
{"schema": "m4-target-provisioning-state/v1",
 "state": "production_active",
 "hmac_root_block": "BLOCK_KEY2",
 "hmac_root_digest_sha256": "2222222222222222222222222222222222222222222222222222222222222222",
 "identity_digest_sha256": "3333333333333333333333333333333333333333333333333333333333333333"}
EOF

# Hard acceptance condition: production profile plus the public KAT root is
# always refused, even with a ceremony id and a matching device observation.
cat > "$TMP/provisioning-public.json" <<'EOF'
{"schema": "m4-target-provisioning-state/v1",
 "state": "production_active",
 "hmac_root_block": "BLOCK_KEY2",
 "hmac_root_digest_sha256": "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd",
 "identity_digest_sha256": "3333333333333333333333333333333333333333333333333333333333333333"}
EOF
if python3 "$TOOL" assemble --board-tag board-next \
    --security-info "$TMP/security-info.txt" \
    --secure-download-mode disabled \
    --root-profile ROOT_PROD \
    --hmac-root-block BLOCK_KEY2 \
    --production-ceremony-id ceremony-1 \
    --hmac-root-digest-sha256 630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd \
    --provisioning-state "$TMP/provisioning-public.json" \
    --out "$TMP/prod-public.json" >/dev/null 2>&1; then
    bad "production profile plus the public KAT root is refused"
else
    pass "production profile plus the public KAT root is refused"
fi

if python3 "$TOOL" assemble --board-tag board-next \
    --security-info "$TMP/security-info.txt" \
    --secure-download-mode disabled \
    --root-profile ROOT_PROD \
    --hmac-root-block BLOCK_KEY2 \
    --production-ceremony-id ceremony-1 \
    --hmac-root-digest-sha256 2222222222222222222222222222222222222222222222222222222222222222 \
    --out "$TMP/prod-no-state.json" >/dev/null 2>&1; then
    bad "ROOT_PROD without a provisioning-state observation is refused"
else
    pass "ROOT_PROD without a provisioning-state observation is refused"
fi

python3 "$TOOL" assemble --board-tag board-next --date 2026-12-13 \
    --security-info "$TMP/security-info.txt" \
    --key-digests "$TMP/key-digests.json" \
    --secure-download-mode disabled \
    --root-profile ROOT_PROD \
    --hmac-root-block BLOCK_KEY2 \
    --production-ceremony-id ceremony-1 \
    --hmac-root-digest-sha256 2222222222222222222222222222222222222222222222222222222222222222 \
    --provisioning-state "$TMP/provisioning-prod.json" \
    --out "$TMP/prod-bound.json" >/dev/null 2>&1
if python3 - "$TMP/prod-bound.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
r = d["root_profile"]
assert r["consistent"] is True
assert r["declared"] == "ROOT_PROD"
assert r["hmac_root_block"] == "BLOCK_KEY2"
assert r["device_binding"]["state"] == "production_active"
assert r["device_binding"]["root_matches"] is True
assert d["domain_separation"]["distinct"] is True
PY
then
    pass "a production root is bound to a production-active device"
else
    bad "a production root is bound to a production-active device"
fi

if python3 "$TOOL" assemble --board-tag board-next \
    --security-info "$TMP/security-info.txt" \
    --secure-download-mode disabled \
    --root-profile ROOT_QUAL_EPHEMERAL \
    --hmac-root-block BLOCK_KEY2 \
    --hmac-root-digest-sha256 2222222222222222222222222222222222222222222222222222222222222222 \
    --provisioning-state "$TMP/provisioning-prod.json" \
    --out "$TMP/qual-on-prod.json" >/dev/null 2>&1; then
    bad "a qualification profile cannot sit on a production-active device"
else
    pass "a qualification profile cannot sit on a production-active device"
fi

if python3 "$TOOL" assemble --board-tag board-next \
    --security-info "$TMP/security-info.txt" \
    --secure-download-mode disabled \
    --hmac-root-digest-sha256 2222222222222222222222222222222222222222222222222222222222222222 \
    --out "$TMP/no-profile.json" >/dev/null 2>&1; then
    bad "a root identifier without a declared profile is refused"
else
    pass "a root identifier without a declared profile is refused"
fi

# A test build may carry a default but it cannot select the production profile
# and the assembler never adopts the default on the caller's behalf.
cat > "$TMP/build-test.json" <<'EOF'
{"idf_version": "v5.4.4", "test_build": true,
 "default_root_profile": "ROOT_QUAL_EPHEMERAL",
 "root_profile": "ROOT_PROD"}
EOF
if python3 "$TOOL" assemble --board-tag board-next \
    --security-info "$TMP/security-info.txt" \
    --secure-download-mode disabled \
    --root-profile ROOT_PROD \
    --hmac-root-block BLOCK_KEY2 \
    --production-ceremony-id ceremony-1 \
    --hmac-root-digest-sha256 2222222222222222222222222222222222222222222222222222222222222222 \
    --provisioning-state "$TMP/provisioning-prod.json" \
    --build-record "$TMP/build-test.json" \
    --out "$TMP/test-build-prod.json" >/dev/null 2>&1; then
    bad "a test build cannot override the production policy"
else
    pass "a test build cannot override the production policy"
fi

cat > "$TMP/build-default.json" <<'EOF'
{"idf_version": "v5.4.4", "test_build": true,
 "default_root_profile": "ROOT_QUAL_EPHEMERAL"}
EOF
if python3 "$TOOL" assemble --board-tag board-next \
    --security-info "$TMP/security-info.txt" \
    --secure-download-mode disabled \
    --build-record "$TMP/build-default.json" \
    --out "$TMP/default-only.json" >/dev/null 2>&1; then
    bad "a test-build default is not adopted silently"
else
    pass "a test-build default is not adopted silently"
fi

# K_state and K_wrap must stay independently domain-separated, and the tool
# constants must match the two device ports.
if python3 - "$TOOL" <<'PY'
import importlib.util
import pathlib
import sys

spec = importlib.util.spec_from_file_location("baseline", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
sep = module.domain_separation()
assert sep["distinct"] is True
assert sep["k_state_domain"] == "m4/provisioning-state/v1"
assert sep["k_wrap_domain"] == "m4/unwrap-key/v1"

state = pathlib.Path("..").resolve() / "components/m4_state_port/include/m4_state_port.h"
unwrap = pathlib.Path("..").resolve() / "components/m4_unwrap_port/include/m4_unwrap_port.h"
state_text = state.read_text()
unwrap_text = unwrap.read_text()
assert '#define M4_STATE_PORT_KSTATE_DOMAIN "m4/provisioning-state/v1"' in state_text
assert "#define M4_STATE_PORT_KSTATE_DOMAIN_BYTES 24u" in state_text
assert "#define M4_STATE_PORT_HMAC_KEY 2" in state_text
assert '#define M4_UNWRAP_PORT_KWRAP_DOMAIN "m4/unwrap-key/v1"' in unwrap_text
assert "#define M4_UNWRAP_PORT_KWRAP_DOMAIN_BYTES 16u" in unwrap_text
assert "#define M4_UNWRAP_PORT_HMAC_KEY 2" in unwrap_text
PY
then
    pass "K_state and K_wrap are domain-separated and match the C ports"
else
    bad "K_state and K_wrap are domain-separated and match the C ports"
fi

if LC_ALL=C grep -nP '[^\x00-\x7F]' "$TOOL" check_m4_target_baseline.sh; then
    bad "ASCII only, no em dashes"
else
    pass "ASCII only, no em dashes"
fi

# The committed Board A baseline must stay consistent with the H3-B pack and
# the frozen security state.
BOARD_A_BASELINE="$REPO/logs/m4/target-baseline/2026-12-12-board-a/baseline.json"
if [ -f "$BOARD_A_BASELINE" ]; then
    if python3 - "$BOARD_A_BASELINE" "$REPO/logs/m4/h3/2026-12-12-board-a/h3b/results.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
h3b = json.load(open(sys.argv[2]))
assert d["schema"] == "m4-target-security-baseline/v1"
assert d["board_tag"] == "board-a"
assert d["completeness"]["complete"] is True
assert d["root_profile"]["declared"] == "ROOT_KAT_PUBLIC"
assert d["root_profile"]["consistent"] is True
assert d["security"]["secure_boot"] == "enabled"
assert d["security"]["secure_download_mode"] == "enabled"
assert d["security"]["flash_encryption"] == "disabled"
assert d["security"]["jtag"] == "permanently disabled"
assert d["efuse"]["enrolled_digests"][0]["purpose"] == "SECURE_BOOT_DIGEST0"
assert d["efuse"]["hmac"]["available"] is True
assert d["ota"]["otadata"]["offset"] == 0x15000
assert len(d["ota"]["app_slots"]) == 2
assert d["ota"]["has_factory"] is False
assert d["artifacts"]["app_sha256"] == h3b["variants"]["control"]["image_sha256"]
PY
    then
        pass "the committed Board A baseline matches the H3-B control image"
    else
        bad "the committed Board A baseline matches the H3-B control image"
    fi
    if grep -qE '[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}|/home/|/Users/|BEGIN [A-Z ]*PRIVATE KEY' "$BOARD_A_BASELINE"; then
        bad "the committed Board A baseline is sanitised"
    else
        pass "the committed Board A baseline is sanitised"
    fi
else
    bad "the committed Board A baseline is present"
fi

if [ "$fail" -ne 0 ]; then
    printf '\nM4-I3 target baseline gate FAIL\n'
    exit 1
fi

printf '\nM4-I3 target baseline gate PASS (host only, no board)\n'
exit 0
