#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Standalone security Gate 2 evidence gate.
#
# Runs the security profile of the Gate 2 evidence runner: HQ-2.1, HQ-2.2,
# HQ-2.3, HQ-2.5, HQ-2.6 and HQ-2.7. The package-authentication ordering test
# (HQ-2.4) and the secure loader belong to the optional consumer integration
# test.
#
# The gate then checks the record itself: all six security tests are present,
# HQ-2.4 is absent, every verdict is PASS, every log and artifact hash matches
# its file, and the runner and wrapper hashes are recorded. It mutates copies
# of the record and proves the verifier rejects a missing test, a changed
# verdict, a changed log hash and a changed artifact hash.
#
# This gate is host-only. It must not open a serial device or touch an eFuse.

set -u

RUNNER=../tools/security_gate2_runner.py
OUT=build/security_gate2/current
TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT INT TERM

fail=0
pass() { printf 'PASS  %s\n' "$1"; }
bad()  { printf 'FAIL  %s\n' "$1"; fail=1; }

if python3 "$RUNNER" --allow-dirty --out "$OUT" >"$TMP/run.log" 2>&1; then
    pass "security Gate 2 runner exits zero"
else
    bad "security Gate 2 runner exits zero"
    cat "$TMP/run.log"
fi

if [ -f "$OUT/run.json" ]; then
    pass "security Gate 2 record exists"
else
    bad "security Gate 2 record exists"
    printf '\nsecurity Gate 2 evidence gate FAIL\n'
    exit 1
fi

if python3 ../tools/security_gate2_check.py "$OUT/run.json" \
        "$(cd .. && pwd)"; then
    pass "the security Gate 2 record is complete and internally consistent"
else
    bad "the security Gate 2 record is complete and internally consistent"
fi


# Tamper checks on a copy of the record.
if python3 ../tools/security_gate2_check.py "$OUT/run.json" \
        "$(cd .. && pwd)" --selftest; then
    pass "the verifier rejects the tampered records"
else
    bad "the verifier rejects the tampered records"
fi

if [ "$fail" -ne 0 ]; then
    printf '\nsecurity Gate 2 evidence gate FAIL\n'
    exit 1
fi
printf '\nsecurity Gate 2 evidence gate PASS\n'
