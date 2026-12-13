#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# M4-I3 H7 lifecycle host validation gate.
#
# Builds the real pure lifecycle modules with sanitizers and drives one ordered
# device history: factory, qualification isolation, production pending,
# production active, firmware rollback, model rollback, OTA interruption,
# corrupted state, factory retirement, decommission and post-decommission.
#
# The invariant is that no partially completed identity or protection
# operation can present itself as production_active. H7.9 (KEY5 decommission)
# stays the final hardware operation on Board C; this gate never reads or
# burns an eFuse.
#
# Run from host/: ./check_m4_h7_lifecycle.sh

set -u

CC=${CC:-cc}
PROVDIR=../components/m4_provisioning
GENDIR=../components/m4_generation

SAN=""
if printf 'int main(void){return 0;}\n' | \
   "$CC" -x c -fsanitize=address,undefined -o /dev/null - >/dev/null 2>&1; then
    SAN="-fsanitize=address,undefined -fno-omit-frame-pointer -g"
    echo "sanitizers: address,undefined ($CC)"
else
    echo "sanitizers: unavailable ($CC); running the same cases unsanitized"
fi

mkdir -p build
# shellcheck disable=SC2086
"$CC" $SAN -O1 -std=gnu11 -Wall -Wextra -Werror \
    -Icompat -I../third_party/sha256 -I"$GENDIR/include" -I"$PROVDIR/include" \
    -o build/m4_h7_lifecycle_probe m4_h7_lifecycle_probe.c \
    "$GENDIR/m4_generation.c" "$PROVDIR/m4_provisioning_state.c" \
    "$PROVDIR/m4_ota_model.c" "$PROVDIR/m4_decommission.c" \
    compat/rt_sec_format.c ../third_party/sha256/sha256.c || exit 1

ASAN_OPTIONS=detect_leaks=0 ./build/m4_h7_lifecycle_probe || exit 1

fail=0
pass() { printf 'PASS  %s\n' "$1"; }
bad()  { printf 'FAIL  %s\n' "$1"; fail=1; }

if nm build/m4_h7_lifecycle_probe 2>/dev/null | \
        grep -qE 'esp_efuse|esp_ota|esp_partition|nvs_|esp_flash|esp_ds_'; then
    bad "the lifecycle probe has no hardware, storage or DS symbol"
else
    pass "the lifecycle probe has no hardware, storage or DS symbol"
fi

# The lifecycle modules are pure. Strip comments and check the sources.
BANNED='esp_efuse_|esp_ota_|esp_partition_|esp_flash_|nvs_set|nvs_commit|nvs_erase|esp_ds_|mbedtls_|esp_hmac|hmac_calculate|esp_secure_boot'
STRIPPED=$(mktemp)
trap 'rm -f "$STRIPPED"' EXIT
cat "$PROVDIR/m4_provisioning_state.c" "$PROVDIR/m4_ota_model.c" \
    "$PROVDIR/m4_decommission.c" "$GENDIR/m4_generation.c" | \
    sed 's://.*$::' > "$STRIPPED"
if grep -nE "$BANNED" "$STRIPPED"; then
    bad "the lifecycle modules call no hardware or storage API"
else
    pass "the lifecycle modules call no hardware or storage API"
fi

if LC_ALL=C grep -nP '[^\x00-\x7F]' \
        m4_h7_lifecycle_probe.c check_m4_h7_lifecycle.sh; then
    bad "the H7 sources are ASCII"
else
    pass "the H7 sources are ASCII"
fi

# H7.9 remains the terminal hardware step and the terminal generation is fixed.
if grep -q 'M4_DECOM_TERMINAL_G 16u' "$PROVDIR/include/m4_decommission.h" && \
        grep -q 'M4_MAX_GENERATION 16u' "$GENDIR/include/m4_generation.h"; then
    pass "H7.9 keeps G=16 as the terminal generation"
else
    bad "H7.9 keeps G=16 as the terminal generation"
fi

if [ "$fail" -ne 0 ]; then
    printf '\nM4-I3 H7 lifecycle gate FAIL\n'
    exit 1
fi

printf '\nM4-I3 H7 lifecycle gate PASS (host only, no board, no burn)\n'
exit 0
