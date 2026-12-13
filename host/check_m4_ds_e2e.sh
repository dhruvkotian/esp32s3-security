#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# M4-I3 H5 end-to-end DS identity gate.
#
# Generates a temporary RSA-3072 identity with OpenSSL and exercises the whole
# software chain before the KEY3 hardware campaign:
#
#   parameter conversion -> encrypted 1604-byte record -> record verification
#   -> independent public signature verification
#
# The matrix covers IV uniqueness, repeated record generation, parameter
# conversion refusals, invalid record lengths, a wrong HMAC key, modified
# records, public-key consistency and signature consistency. It also runs the
# C converter matrix, which proves the output struct is zeroed on every
# refusal.
#
# The temporary identity exists only in a private temporary directory and is
# deleted when the tool exits. The tool prints no key material.
#
# `esp_ds_sign()` is not called. It remains HQ-3.10 and HQ-3.11 on Board C.
#
# Run from host/: ./check_m4_ds_e2e.sh

set -u

REPO=$(cd "$(dirname "$0")/.." && pwd)
TOOL="$REPO/tools/m4_ds_e2e.py"

fail=0
pass() { printf 'PASS  %s\n' "$1"; }
bad()  { printf 'FAIL  %s\n' "$1"; fail=$((fail + 1)); }

if [ ! -f "$TOOL" ]; then
    bad "the H5 end-to-end tool is present"
    printf '\nM4-I3 H5 end-to-end gate FAIL\n'
    exit 1
fi

if python3 "$TOOL" >/tmp/m4-ds-e2e.out 2>&1; then
    pass "the H5 end-to-end DS record matrix passes"
else
    bad "the H5 end-to-end DS record matrix"
    cat /tmp/m4-ds-e2e.out
fi

# Failure-path zeroisation is a C property of the converter, not a Python
# helper. Reuse the existing 51-check matrix so this gate names the evidence.
if ./check_m4_ds_params.sh >/tmp/m4-ds-e2e-params.out 2>&1; then
    pass "the C converter zeroises its output on every refusal"
else
    bad "the C converter zeroises its output on every refusal"
    tail -20 /tmp/m4-ds-e2e-params.out
fi

# The tool must stay a host-only, test-only path. Comments are stripped first
# because the documentation names the device APIs the tool deliberately avoids.
CODE=$(mktemp)
trap 'rm -f "$CODE"' EXIT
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
if grep -nE 'esp_ds_sign|esp_ds_encrypt_params|esp_efuse_|esp_partition_|esp_ota_|esp_flash_|nvs_|mbedtls_|hmac_calculate|esp_hmac' \
        "$CODE"; then
    bad "the end-to-end tool calls no device, eFuse, flash or DS API"
else
    pass "the end-to-end tool calls no device, eFuse, flash or DS API"
fi

if LC_ALL=C grep -nP '[^\x00-\x7F]' "$TOOL" check_m4_ds_e2e.sh; then
    bad "the H5 end-to-end sources are ASCII"
else
    pass "the H5 end-to-end sources are ASCII"
fi

# No private key material, host path or MAC may be committed with the fixture.
if find "$REPO/logs/m4/gate3-readiness/ds-params" -maxdepth 1 \
        \( -name '*.pem' -o -name '*.key' -o -name '*.der' \) | grep -q .; then
    bad "no private identity is committed with the DS fixtures"
else
    pass "no private identity is committed with the DS fixtures"
fi

if grep -qE '/home/|/Users/|BEGIN [A-Z ]*PRIVATE KEY' "$TOOL"; then
    bad "the tool carries no host path or private key"
else
    pass "the tool carries no host path or private key"
fi

if [ "$fail" -ne 0 ]; then
    printf '\nM4-I3 H5 end-to-end gate FAIL\n'
    exit 1
fi

printf '\nM4-I3 H5 end-to-end gate PASS (host only, no board)\n'
exit 0
