#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# M4-I3 first-boot eFuse side-effect gate.
#
# This is the hard build and provisioning gate before a new secure image boots.
# It compares a sanitised before/after eFuse summary against a declared delta:
#
#   * first-secure-boot: only SPI_BOOT_CRYPT_CNT 0->1 and the two download
#     cache disables may change;
#   * station-key-provisioning: the digest, XTS, D_ROOT and KEY3 blocks, their
#     purposes, the empty-slot revocation, the protection bits and all three
#     JTAG controls;
#   * decommission: SECURE_VERSION 0->0xFFFF, WR_DIS.BLOCK_KEY5 and the KEY5
#     marker.
#
# Every other field must be unchanged. A missing, null or extra field, an
# unexpected bit, a cleared bit or an undeclared secret-block change is a hard
# failure. The tool never talks to a board and never writes an eFuse.
#
# Run from host/: ./check_m4_efuse_first_boot.sh

set -u

REPO=$(cd "$(dirname "$0")/.." && pwd)
TOOL="$REPO/tools/m4_efuse_first_boot.py"

fail=0
pass() { printf 'PASS  %s\n' "$1"; }
bad()  { printf 'FAIL  %s\n' "$1"; fail=$((fail + 1)); }

if [ ! -f "$TOOL" ]; then
    bad "the first-boot eFuse tool is present"
    printf '\nM4-I3 first-boot eFuse gate FAIL\n'
    exit 1
fi

if python3 "$TOOL" selftest >/tmp/m4-efuse-selftest.out 2>&1; then
    pass "the first-boot eFuse manifest self-test passes"
else
    bad "the first-boot eFuse manifest self-test"
    cat /tmp/m4-efuse-selftest.out
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

python3 - "$TOOL" "$TMP" <<'PY'
import importlib.util
import json
import pathlib
import sys

spec = importlib.util.spec_from_file_location("efuse", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
out = pathlib.Path(sys.argv[2])

for configuration in module.CONFIGURATIONS:
    manifest = module.build_manifest(configuration)
    (out / f"{configuration}.manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    base = module.synthetic_base()
    for field, value in manifest["preconditions"].items():
        base[field] = "a5" * 32 if value == "present" else value
    after = module.apply_changes(base, manifest["changes"])
    (out / f"{configuration}.before.json").write_text(
        json.dumps(module.as_summary(base), indent=2) + "\n")
    (out / f"{configuration}.after.json").write_text(
        json.dumps(module.as_summary(after), indent=2) + "\n")
PY

for configuration in first-secure-boot station-key-provisioning \
        key3-ds-provisioning decommission; do
    if python3 "$TOOL" check \
            --manifest "$TMP/$configuration.manifest.json" \
            --before "$TMP/$configuration.before.json" \
            --after "$TMP/$configuration.after.json" >/dev/null 2>&1; then
        pass "the $configuration manifest accepts its declared delta"
    else
        bad "the $configuration manifest accepts its declared delta"
    fi
done

python3 - "$TMP" <<'PY'
import json
import pathlib
import sys

out = pathlib.Path(sys.argv[1])
first = json.loads((out / "first-secure-boot.after.json").read_text())
# Unexpected Secure Download Mode change.
bad_mode = dict(first)
bad_mode["DIS_DOWNLOAD_MODE"] = {"raw_value": "1"}
(out / "mut-mode.json").write_text(json.dumps(bad_mode))
# Missing required field.
missing = dict(first)
del missing["WR_DIS"]
(out / "mut-missing.json").write_text(json.dumps(missing))
# Null required field.
nulled = dict(first)
nulled["RD_DIS"] = {"raw_value": None}
(out / "mut-null.json").write_text(json.dumps(nulled))
# Over-burned protection bit.
over = dict(first)
over["WR_DIS"] = {"raw_value": "4"}
(out / "mut-over.json").write_text(json.dumps(over))
# Missing declared side effect.
rolled = dict(first)
rolled["DIS_DOWNLOAD_ICACHE"] = {"raw_value": "0"}
(out / "mut-rolled.json").write_text(json.dumps(rolled))
PY

for mutation in mode missing null over rolled; do
    if python3 "$TOOL" check \
            --manifest "$TMP/first-secure-boot.manifest.json" \
            --before "$TMP/first-secure-boot.before.json" \
            --after "$TMP/mut-$mutation.json" >/dev/null 2>&1; then
        bad "the first-boot gate rejects the $mutation mutation"
    else
        pass "the first-boot gate rejects the $mutation mutation"
    fi
done

# The manifest may declare a secret block only by presence, and must never
# carry a key value, a host path or a MAC.
if python3 - "$TOOL" "$TMP" <<'PY'
import json
import pathlib
import sys

tool = pathlib.Path(sys.argv[1])
out = pathlib.Path(sys.argv[2])
for path in sorted(out.glob("*.manifest.json")):
    text = path.read_text()
    data = json.loads(text)
    assert data["schema"] == "m4-efuse-first-boot/v1"
    assert data["host_only"] is True and data["writes_efuse"] is False
    assert "required_fields" in data and len(data["required_fields"]) >= 20
    for change in data["changes"]:
        if change["field"].startswith("BLOCK_KEY"):
            assert change["kind"] == "provisioned"
            assert "to" not in change
    assert "a5a5" not in text
    assert "BEGIN " not in text
    assert "/home/" not in text and "/Users/" not in text
PY
then
    pass "the manifests record presence, not secret key values"
else
    bad "the manifests record presence, not secret key values"
fi

# The tool must stay a comparison path with no board or burn call. The module
# docstring is stripped because it names the command it consumes.
CODE=$(mktemp)
trap 'rm -rf "$TMP" "$CODE"' EXIT
python3 - "$TOOL" > "$CODE" <<'PY'
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
text = re.sub(r'""".*?"""', "", text, count=1, flags=re.S)
text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
text = re.sub(r"//[^\n]*", "", text)
text = re.sub(r"#[^\n]*", "", text)
print(text)
PY
if grep -nE 'espefuse|esp_efuse_write|esp_efuse_burn|write_field|burn_key|esp_partition_write|esp_flash_write|subprocess|socket|requests' "$CODE"; then
    bad "the first-boot tool has no board, burn or network path"
else
    pass "the first-boot tool has no board, burn or network path"
fi

if LC_ALL=C grep -nP '[^\x00-\x7F]' "$TOOL" check_m4_efuse_first_boot.sh; then
    bad "the first-boot eFuse sources are ASCII"
else
    pass "the first-boot eFuse sources are ASCII"
fi

if [ "$fail" -ne 0 ]; then
    printf '\nM4-I3 first-boot eFuse gate FAIL\n'
    exit 1
fi

printf '\nM4-I3 first-boot eFuse gate PASS (host only, no board, no burn)\n'
exit 0
