#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# M4-I3 H6 protection-closure host gate.
#
# Runs the host model of the pilot eFuse protection matrix:
#
#   - the synthetic fully closed state must pass at protection_closed and
#     encrypted_boot;
#   - the frozen Board A capture must be rejected, with unknown protection
#     fields and the observable failures named;
#   - every mutation in the self-test must be rejected for the named field.
#
# This is a Class A preflight. It does not read a board, burn an eFuse, enable
# flash encryption or boot an encrypted image. H6.1 to H6.9 and HQ-3.3, HQ-3.5
# and HQ-3.8 remain hardware results on Board C. Gate 3 stays BLOCKED.
#
# Run from host/: ./check_m4_h6_protection.sh

set -u

TOOL=../tools/m4_h6_protection.py
DIR=../logs/m4/gate3-readiness/h6-protection
OUT=build/m4_h6_protection.out

fail=0
pass() { printf 'PASS  %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; fail=$((fail + 1)); }

mkdir -p build

if [ ! -f "$TOOL" ]; then
    bad "the H6 protection model is present"
    printf '\nM4-I3 H6 protection gate FAIL\n'
    exit 1
fi

if python3 "$TOOL" --selftest >"$OUT" 2>&1; then
    if grep -qE '^[0-9]+ checks, 0 failure\(s\)$' "$OUT"; then
        checks=$(grep -oE '^[0-9]+ checks' "$OUT" | grep -oE '^[0-9]+')
        pass "the synthetic, mutation and unknown-field matrix passes ($checks checks)"
    else
        bad "the synthetic, mutation and unknown-field matrix passes"
        cat "$OUT"
    fi
else
    bad "the synthetic, mutation and unknown-field matrix passes"
    cat "$OUT"
fi

if python3 "$TOOL" --observation \
        "$DIR/synthetic-complete.json" --stage encrypted_boot >"$OUT" 2>&1; then
    if grep -q '^closed: yes$' "$OUT"; then
        pass "the complete synthetic pilot state is accepted"
    else
        bad "the complete synthetic pilot state is accepted"
        cat "$OUT"
    fi
else
    bad "the complete synthetic pilot state is accepted"
    cat "$OUT"
fi

python3 "$TOOL" --observation "$DIR/board-a.json" --stage encrypted_boot \
    >"$OUT" 2>&1
rc=$?
if [ "$rc" -eq 1 ] && grep -q '^closed: NO$' "$OUT" && \
   grep -q 'key3.purpose' "$OUT" && \
   grep -q 'flash_encryption.enabled' "$OUT" && \
   grep -q 'download' "$OUT" && \
   grep -q 'UNKNOWN' "$OUT"; then
    pass "the partial Board A capture is rejected with unknown fields"
else
    bad "the partial Board A capture is rejected with unknown fields"
    cat "$OUT"
fi

for file in "$TOOL" "$DIR/synthetic-complete.json" "$DIR/board-a.json" \
            "$DIR/README.md"; do
    if LC_ALL=C grep -nP '[^\x00-\x7F]' "$file"; then
        bad "$(basename "$file") is ASCII"
    else
        pass "$(basename "$file") is ASCII"
    fi
done

if grep -qE '[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}|BEGIN [A-Z ]*PRIVATE KEY|/home/|/Users/' \
        "$TOOL" "$DIR"/*.json; then
    bad "the H6 model carries no secret or host path"
else
    pass "the H6 model carries no secret or host path"
fi

if [ "$fail" -ne 0 ]; then
    printf '\nM4-I3 H6 protection gate FAIL\n'
    exit 1
fi

printf '\nM4-I3 H6 protection gate PASS (host only, no board, Gate 3 BLOCKED)\n'
exit 0
