#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Provider ABI, behaviour and mutual-exclusion gate.
#
# The runtime repository owns the canonical header. This repository carries a
# pinned copy and one implementation at a time. This gate proves:
#   - the pinned copy matches the recorded digest;
#   - the header compiles with all agreed constants;
#   - the stub and the real provider each satisfy the ABI;
#   - selecting both providers is a compile-time error;
#   - linking both provider objects is a duplicate-symbol error;
#   - model_key() honours its length, ownership, tile lifetime, zeroisation and
#     no-cache contract.
#
# Modes:
#   ./check_provider_abi.sh             all checks
#   ./check_provider_abi.sh exclusion   mutual-exclusion checks only
#   ./check_provider_abi.sh model-key   model_key lifetime checks only
#
# CI runs the two proof groups as separate named steps so each result is
# identifiable in the log. It links only host objects. No board and no hardware
# operation is involved.

set -u

CC=${CC:-cc}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD="$ROOT/build/provider"
SRC="$ROOT/src/provider"
INC="$ROOT/include"
TESTS="$ROOT/tests"
MODE=${1:-all}

case "$MODE" in
    all|exclusion|model-key) ;;
    *)
        printf 'usage: %s [all|exclusion|model-key]\n' "$0" >&2
        exit 2
        ;;
esac

PINNED_SHA256=eb690672decd71501803142c0d9a98f06c26a64f8d485389f104f48208b7dc38
COMMON="-std=c11 -Wall -Wextra -Werror -I$INC"

fail=0
pass() { printf 'PASS  %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; fail=$((fail + 1)); }

mkdir -p "$BUILD"

check_header_digest() {
    # The pinned digest is recorded next to the header, not hard-coded here,
    # so a reviewed header update changes one file.
    PINNED_FILE="$INC/esp32s3_security_provider.sha256"
    if [ -f "$PINNED_FILE" ]; then
        want=$(cut -d' ' -f1 "$PINNED_FILE")
    else
        want="$PINNED_SHA256"
    fi
    got=$(sha256sum "$INC/esp32s3_security_provider.h" | cut -d' ' -f1)
    if [ "$got" = "$want" ]; then
        pass "the pinned provider header matches its recorded digest"
    else
        bad "the pinned provider header matches its recorded digest"
    fi
}

compile_support() {
    if "$CC" $COMMON -c -o "$BUILD/names.o" \
            "$SRC/esp32s3_sec_provider_names.c" \
        && "$CC" $COMMON -c -o "$BUILD/util.o" \
            "$SRC/esp32s3_sec_provider_util.c"; then
        pass "the shared provider support files compile"
    else
        bad "the shared provider support files compile"
        return 1
    fi
}

run_exclusion() {
    printf '\n== PROVIDER MUTUAL EXCLUSION PROOF ==\n'
    check_header_digest
    compile_support || return 1

    # A provider must be selected explicitly.
    if "$CC" $COMMON -c -o "$BUILD/none.o" \
            "$SRC/esp32s3_sec_provider_stub.c" >/dev/null 2>&1; then
        bad "build option check: a provider without a selector is rejected"
    else
        pass "build option check: a provider without a selector is rejected"
    fi

    # Selecting both providers is a compile-time error.
    if "$CC" $COMMON -DESP32S3_SEC_PROVIDER_STUB \
            -DESP32S3_SEC_PROVIDER_REAL \
            -c -o "$BUILD/both.o" \
            "$SRC/esp32s3_sec_provider_real.c" >/dev/null 2>&1; then
        bad "build option check: selecting both providers is rejected at compile time"
    else
        pass "build option check: selecting both providers is rejected at compile time"
    fi

    # Build each provider separately.
    if "$CC" $COMMON -DESP32S3_SEC_PROVIDER_STUB \
            -c -o "$BUILD/stub.o" "$SRC/esp32s3_sec_provider_stub.c" \
        && "$CC" $COMMON -DESP32S3_SEC_PROVIDER_REAL \
            -c -o "$BUILD/real.o" "$SRC/esp32s3_sec_provider_real.c"; then
        pass "the stub and real providers both compile"
    else
        bad "the stub and real providers both compile"
        return 1
    fi

    # ABI conformance against the stub.
    if "$CC" $COMMON -o "$BUILD/abi_test" "$TESTS/provider_abi_test.c" \
            "$BUILD/stub.o" "$BUILD/names.o" "$BUILD/util.o" \
        && "$BUILD/abi_test"; then
        pass "the provider ABI constants and layout are conformant"
    else
        bad "the provider ABI constants and layout are conformant"
    fi

    # Stub fail-closed behaviour.
    if "$CC" $COMMON -o "$BUILD/stub_test" "$TESTS/provider_stub_test.c" \
            "$BUILD/stub.o" "$BUILD/names.o" "$BUILD/util.o" \
        && "$BUILD/stub_test"; then
        pass "the stub provider fails closed"
    else
        bad "the stub provider fails closed"
    fi

    # Negative link test. Both objects define the same provider symbols. The
    # link must fail, and it must fail for duplicate symbols rather than for an
    # unrelated reason. The first diagnostic lines are printed as evidence.
    if "$CC" $COMMON -o "$BUILD/dup_test" "$TESTS/provider_link_main.c" \
            "$BUILD/stub.o" "$BUILD/real.o" "$BUILD/names.o" \
            "$BUILD/util.o" >"$BUILD/dup.log" 2>&1; then
        bad "negative link test: linking both providers is a duplicate-symbol error"
    else
        evidence=$(grep -m 2 -iE 'multiple definition|duplicate symbol' \
                   "$BUILD/dup.log")
        if [ -n "$evidence" ]; then
            printf 'EVIDENCE  %s\n' "$evidence"
            pass "negative link test: linking both providers fails on duplicate symbols"
        else
            bad "negative link test: linking both providers is a duplicate-symbol error"
        fi
    fi
}

run_model_key() {
    printf '\n== MODEL_KEY LIFETIME PROOF ==\n'
    check_header_digest
    compile_support || return 1

    if "$CC" $COMMON -DESP32S3_SEC_PROVIDER_REAL \
            -c -o "$BUILD/real.o" "$SRC/esp32s3_sec_provider_real.c"; then
        pass "the real provider compiles"
    else
        bad "the real provider compiles"
        return 1
    fi

    # The implementation may hold the installed backend table and its
    # installed flag. It must not hold a key cache or a caller pointer.
    static_data=$(awk '/^static/ && $0 !~ /\(/ {print}' \
                  "$SRC/esp32s3_sec_provider_real.c" | tr -d '[:space:]')
    if [ "$static_data" = "staticesp32s3_sec_backend_tg_backend;staticboolg_installed;" ]; then
        pass "implementation audit: the only file-scope state is the copied backend table and its flag"
    else
        printf 'EVIDENCE  file-scope static data: %s\n' "$static_data"
        bad "implementation audit: no key cache or caller pointer is retained"
    fi

    if "$CC" $COMMON -o "$BUILD/real_test" "$TESTS/provider_real_test.c" \
            "$BUILD/real.o" "$BUILD/names.o" "$BUILD/util.o" \
            >"$BUILD/real_test.log" 2>&1 \
        && "$BUILD/real_test" >>"$BUILD/real_test.log" 2>&1; then
        cat "$BUILD/real_test.log"
        for marker in \
            "model_key maximum output length is 32 bytes" \
            "model_key short buffer is refused before plaintext is written" \
            "model_key error paths zero the caller buffer" \
            "model_key writes only the reported length" \
            "model_key re-invokes unwrap on every call and caches nothing" \
            "model_key does not retain the caller backend table pointer"; do
            if grep -qF "$marker" "$BUILD/real_test.log"; then
                pass "lifetime proof: $marker"
            else
                bad "lifetime proof: $marker"
            fi
        done
    else
        cat "$BUILD/real_test.log" 2>/dev/null
        bad "the real provider honours the model_key contract"
    fi

    # Consumer harness: retrieve the key immediately before one authenticated
    # tile operation, use it for that tile only, then zero it at the call site
    # before any other work. The provider cannot clear caller memory, so this
    # is the executable reference for the caller half of the contract.
    if "$CC" $COMMON -o "$BUILD/consumer_test" \
            "$TESTS/provider_consumer_test.c" \
            "$BUILD/real.o" "$BUILD/names.o" "$BUILD/util.o" \
        && "$BUILD/consumer_test"; then
        pass "tile lifetime proof: one key is used for one tile and zeroised by the caller immediately"
    else
        bad "tile lifetime proof: one key is used for one tile and zeroised by the caller immediately"
    fi
}

if [ "$MODE" = "all" ] || [ "$MODE" = "exclusion" ]; then
    run_exclusion
fi
if [ "$MODE" = "all" ] || [ "$MODE" = "model-key" ]; then
    run_model_key
fi

if [ "$fail" -ne 0 ]; then
    printf '\nprovider ABI gate FAIL (%s failure(s), mode %s)\n' "$fail" "$MODE"
    exit 1
fi
printf '\nprovider ABI gate PASS (mode %s)\n' "$MODE"
