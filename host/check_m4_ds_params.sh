#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# M4-I3 DS parameter conversion gate.
#
# Builds the pure m4_ds_params core with sanitizers and compares it
# byte-for-byte against two vectors generated from the pinned Espressif
# reference (espressif/esp_secure_cert_mgr@59cb5cc,
# tools/esp_secure_cert/configure_ds.py, calculate_rsa_ds_params).
#
# It also proves at the source level that the core references no eFuse,
# partition, NVS, OTA, esp_ds, mbedTLS or ESP-IDF error API, and that the new
# sources are ASCII with no em dashes.
#
# This gate is host-only. It does not touch a board, a key slot or the DS
# peripheral. Hardware agreement of esp_ds_encrypt_params() and esp_ds_sign()
# is HQ-3.10.
#
# Run from host/: ./check_m4_ds_params.sh

set -u

CC=${CC:-cc}
PROVDIR=../components/m4_provisioning
SRC="$PROVDIR/m4_ds_params.c"
HDR="$PROVDIR/include/m4_ds_params.h"
PROBE=m4_ds_params_probe.c
FRESH_DIR=build/fresh
VECTOR="$FRESH_DIR/m4_ds_params_vector.h"
FRESH=../tools/m4_ds_params_fresh.py

SAN=""
if printf 'int main(void){return 0;}\n' | \
   "$CC" -x c -fsanitize=address,undefined -o /dev/null - >/dev/null 2>&1; then
    SAN="-fsanitize=address,undefined -fno-omit-frame-pointer -g"
    echo "sanitizers: address,undefined ($CC)"
else
    echo "sanitizers: unavailable ($CC); running the same cases unsanitized"
fi

mkdir -p build "$FRESH_DIR"

# The old fixed vector was published and must never reappear. A committed
# vector is a hard failure; the gate generates one under build/ on every run.
if [ -e ../host/m4_ds_params_vector.h ] || [ -e m4_ds_params_vector.h ]; then
    echo "FAIL  a committed DS vector is present; key material must be fresh"
    exit 1
fi

if ! python3 "$FRESH" --outdir "$FRESH_DIR" --meta "$FRESH_DIR/meta.json"; then
    echo "FAIL  could not generate fresh DS key material"
    exit 1
fi
python3 "$FRESH" --outdir "$FRESH_DIR/again" --meta "$FRESH_DIR/again.json" \
    >/dev/null || exit 1
if python3 - "$FRESH_DIR/meta.json" "$FRESH_DIR/again.json" <<'PY'
import json
import sys
first = json.load(open(sys.argv[1]))
second = json.load(open(sys.argv[2]))
a = first["vectors"]["rsa3072"]["modulus_sha256"]
b = second["vectors"]["rsa3072"]["modulus_sha256"]
if a == b:
    raise SystemExit("two runs produced the same RSA modulus")
print("PASS  two runs produced different fresh RSA moduli")
PY
then :; else echo "FAIL  DS key material is not fresh"; exit 1; fi

# The old published vector header had this digest. It must not match.
OLD_VECTOR_SHA256=337f5351cea69f4fa9add55ae1a3b8f2d0bafa4baed681668a7caaa194f8e673
if [ "$(sha256sum "$VECTOR" | cut -d' ' -f1)" = "$OLD_VECTOR_SHA256" ]; then
    echo "FAIL  the generated vector matches the old published vector"
    exit 1
fi
echo "PASS  the generated vector differs from the old published vector"

# shellcheck disable=SC2086
"$CC" $SAN -O1 -std=gnu11 -Wall -Wextra -Werror \
    -I"$FRESH_DIR" -I../third_party/sha256 -I"$PROVDIR/include" \
    -o build/m4_ds_params_probe "$PROBE" "$SRC" \
    ../third_party/sha256/sha256.c || exit 1

failed=0
output=$(./build/m4_ds_params_probe) || failed=1
printf '%s\n' "$output"

if [ "$failed" -ne 0 ] || ! printf '%s\n' "$output" | \
   grep -qE '^[0-9]+ checks, 0 failure\(s\)$'; then
    echo "FAIL  the host matrix reported a failure"
    exit 1
fi

# The generated metadata must name the pinned reference and carry a public
# operand digest for each vector. No key material is recorded.
if ! python3 - "$FRESH_DIR/meta.json" <<'PY'
import json
import sys
root = json.load(open(sys.argv[1]))
if root.get("reference", {}).get("commit") != \
        "59cb5cce6c63424735393fbbe867b978a69d8cad":
    raise SystemExit("the fresh metadata does not name the pinned reference")
for name in ("rsa3072", "boundary4096"):
    row = root["vectors"].get(name)
    if not row or len(row.get("operand_sha256", "")) != 64:
        raise SystemExit(f"missing operand digest for {name}")
print("PASS  fresh metadata names the pinned reference")
PY
then
    echo "FAIL  the fresh metadata is incomplete"
    exit 1
fi

# The core must stay pure. It may include only its own header and the C
# standard library. Comments are stripped first: the header documents which
# IDF API the device adapter will call.
BANNED='esp_efuse_|esp_partition_|esp_ota_|esp_flash_|nvs_|esp_ds_|mbedtls_|esp_secure_boot|hmac_calculate|esp_hmac|esp_err'
CODE=build/m4_ds_params_code.txt
python3 - "$SRC" "$HDR" > "$CODE" <<'PY'
import re
import sys

for path in sys.argv[1:]:
    text = open(path, encoding="utf-8").read()
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    print(text)
PY
if grep -nE "$BANNED" "$CODE"; then
    echo "FAIL  the core references a hardware, storage, OTA or crypto API"
    exit 1
fi
echo "PASS  the core references no hardware, storage, OTA or crypto API"

for file in "$SRC" "$HDR" "$PROBE" "$FRESH" "$VECTOR" \
            ../logs/m4/gate3-readiness/ds-params/README.md; do
    if [ -e "$file" ] && LC_ALL=C grep -nP '[^\x00-\x7F]' "$file"; then
        echo "FAIL  $file is not ASCII"
        exit 1
    fi
done
echo "PASS  the conversion sources and fresh vector are ASCII"

checks=$(printf '%s\n' "$output" | grep -oE '^[0-9]+ checks' | grep -oE '^[0-9]+')
echo "PASS  M4-I3 DS parameter gate ($checks checks, host only, no board)"
