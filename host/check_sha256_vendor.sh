#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Vendored SHA-256 provenance and known-answer gate.
#
# Proves the vendored copy matches its recorded digest, executes the NIST and
# RFC 4231 vectors, and runs the differential regression against the pinned
# runtime implementation when RUNTIME_TREE points at a runtime checkout.
#
# The differential regression never includes the runtime tree by relative path.
# The path is supplied by the caller. When it is absent the gate still passes
# the known-answer vectors and reports the differential as not run, so the
# security repository can build on its own.

set -u

CC=${CC:-cc}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
VENDOR="$ROOT/third_party/sha256"
BUILD="$ROOT/build/sha256"

fail=0
pass() { printf 'PASS  %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; fail=$((fail + 1)); }

mkdir -p "$BUILD"

if (cd "$VENDOR" && sha256sum -c SHA256SUMS >/dev/null 2>&1); then
    pass "the vendored SHA-256 files match their recorded digests"
else
    bad "the vendored SHA-256 files match their recorded digests"
fi

COMMON="-std=c11 -Wall -Wextra -Werror -I$VENDOR"

if "$CC" $COMMON -o "$BUILD/kat" "$ROOT/tests/sha256_kat_test.c" \
        "$VENDOR/sha256.c" && "$BUILD/kat"; then
    pass "the vendored SHA-256 passes the NIST and RFC 4231 vectors"
else
    bad "the vendored SHA-256 passes the NIST and RFC 4231 vectors"
fi

RUNTIME_TREE=${RUNTIME_TREE:-}
if [ -n "$RUNTIME_TREE" ]; then
    if [ ! -f "$RUNTIME_TREE/src/secure/rt_sec_format.c" ]; then
        bad "RUNTIME_TREE contains the pinned runtime implementation"
    elif "$CC" $COMMON -I"$RUNTIME_TREE/src" \
            -o "$BUILD/diff" "$ROOT/tests/sha256_diff_test.c" \
            "$VENDOR/sha256.c" "$RUNTIME_TREE/src/secure/rt_sec_format.c" \
        && "$BUILD/diff"; then
        pass "the vendored SHA-256 matches the pinned runtime implementation"
    else
        bad "the vendored SHA-256 matches the pinned runtime implementation"
    fi
else
    printf 'SKIP  differential regression: set RUNTIME_TREE to a pinned runtime checkout\n'
fi

if [ "$fail" -ne 0 ]; then
    printf '\nSHA-256 vendor gate FAIL (%s failure(s))\n' "$fail"
    exit 1
fi
printf '\nSHA-256 vendor gate PASS\n'
