#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# M4-I3 encrypted DS record gate.
#
# Assembles the full 1604-byte esp_ds_data_t record for freshly generated DS
# key material on every run:
#
#   offset 0    uint32 rsa_length
#   offset 4    uint8  iv[16]
#   offset 20   uint8  c[1584]
#
# The record is built with the esp_ds_encrypt_params() contract:
#
#   aes_key = HMAC-SHA256(key = hmac_key, message = 0xFF * 32)
#   md      = SHA256(Y || M || Rb || M_prime || length || iv)
#   p       = Y || M || Rb || md || M_prime || length || 0x08 * 8
#   c       = AES-256-CBC(aes_key, iv, p)
#
# The old fixed RSA-3072 key and fixed HMAC key were published with the
# restricted tree. They are excluded here. This gate generates a new RSA key
# and a random HMAC key per run, builds the record with the OpenSSL command
# line tool, cross-checks with the cryptography module when present, decrypts
# the record and verifies the embedded digest and Rb, and proves that a single
# flipped ciphertext byte is rejected.
#
# A committed fixture that happens to match the old published material is a
# hard failure, not a fallback.
#
# This is host-only and test-only. No board, eFuse, flash, key slot or DS
# peripheral is touched. Hardware agreement is HQ-3.10.
#
# Run from host/: ./check_m4_ds_record.sh

set -u

REPO=$(cd .. && pwd)
TOOL="$REPO/tools/m4_ds_record_ref.py"
RECORD_DIR="$REPO/logs/m4/gate3-readiness/ds-params"

fail=0
pass() { printf 'PASS  %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; fail=$((fail + 1)); }

if [ ! -f "$TOOL" ]; then
    bad "the DS record tool is present"
    printf '\nM4-I3 encrypted DS record gate FAIL\n'
    exit 1
fi

# The old published fixtures must not be present in this repository.
for legacy in rsa3072.json rsa3072.dsrec record.json reference-run.json; do
    if [ -e "$RECORD_DIR/$legacy" ]; then
        bad "the legacy DS fixture $legacy is absent"
    else
        pass "the legacy DS fixture $legacy is absent"
    fi
done

if output=$(python3 "$TOOL" --fresh 2>&1); then
    printf '%s\n' "$output"
    if printf '%s\n' "$output" | grep -q 'fresh key material'; then
        pass "the record is built from fresh key material"
    else
        bad "the record reports fresh key material"
    fi
else
    printf '%s\n' "$output"
    bad "the fresh DS record matrix passes"
fi

# The tool must refuse to treat a legacy committed fixture as valid.
if python3 "$TOOL" --check >/tmp/m4-ds-record-check.out 2>&1; then
    if grep -q 'absent by design' /tmp/m4-ds-record-check.out; then
        pass "the tool reports the legacy fixtures as absent by design"
    else
        bad "the tool reports the legacy fixtures as absent by design"
    fi
else
    bad "the tool reports the legacy fixtures as absent by design"
fi

for file in "$TOOL" "$RECORD_DIR/README.md"; do
    if [ ! -f "$file" ]; then
        bad "$(basename "$file") is present"
        continue
    fi
    if LC_ALL=C grep -nP '[^\x00-\x7F]' "$file"; then
        bad "$(basename "$file") is ASCII"
    else
        pass "$(basename "$file") is ASCII"
    fi
done

if [ "$fail" -ne 0 ]; then
    printf '\nM4-I3 encrypted DS record gate FAIL (%s failure(s))\n' "$fail"
    exit 1
fi
printf '\nM4-I3 encrypted DS record gate PASS\n'
