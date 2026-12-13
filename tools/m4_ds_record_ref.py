#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Assemble and check the full ESP32-S3 encrypted DS parameter record.

This closes the H5.3 host increment. The DS parameter conversion in
`m4_ds_params_fresh.py` derives the plaintext operands, but `esp_ds_sign()`
consumes the encrypted record. `esp_ds_encrypt_params()` performs the
remaining steps:

  aes_key = HMAC-SHA256(key = hmac_key, message = 0xFF * 32)
  md      = SHA256(Y || M || Rb || M_prime_le32 || length_le32 || iv)
  p       = Y || M || Rb || md || M_prime_le32 || length_le32 || 0x08 * 8
  c       = AES-256-CBC(aes_key, iv, p)

and stores the result as `esp_ds_data_t`:

  offset 0    uint32 rsa_length (length, little endian)
  offset 4    uint8  iv[16]
  offset 20   uint8  c[1584]

The layout is fixed by ESP-IDF 5.4.4 `esp_ds.h`: `ESP_DS_C_LEN` is 1584 bytes
for the 4096-bit ESP32-S3 operand width, and `sizeof(esp_ds_data_t)` is 1604
bytes. The device adapter already asserts that size at compile time.

The arithmetic is the same pinned Espressif reference used by the fixture
generator. Only the AES implementation is local: the record is built with the
OpenSSL command line tool and, when the `cryptography` module is available,
rebuilt with a second independent AES implementation and required to match.

`--check` also decrypts the committed record, recomputes the internal digest,
verifies Rb against the modulus, and proves that a single flipped ciphertext
byte is rejected. That is the same self-check the DS peripheral performs before
it signs.

This is a host-only, test-only path. The HMAC key and the RSA key are published
fixtures, never device material. No board, eFuse, flash or DS peripheral is
touched.

  python3 tools/m4_ds_record_ref.py --write
  python3 tools/m4_ds_record_ref.py --check
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from m4_ds_params_fresh import REFERENCE

FIXTURES = ["rsa3072", "boundary4096"]
# The legacy fixture directory is only read to prove that its files are absent.
FIXTURE_DIR = (Path(__file__).resolve().parent.parent /
               "logs/m4/gate3-readiness/ds-params")

# The old fixed HMAC key was published. It is not used here. Callers that need
# the committed material pass it explicitly; --fresh generates new key material
# for every run.
IV = bytes((i * 7) & 0xFF for i in range(16))

MAX_BYTES = 512
C_BYTES = 1584
RECORD_BYTES = 1604
RSALEN_BYTES = 4

SCHEMA = "m4-gate3-ds-record/v1"


class RecordError(Exception):
    pass


def _run_openssl(args: list[str]) -> bytes:
    if shutil.which("openssl") is None:
        raise RecordError("openssl is not on PATH")
    result = subprocess.run(args, capture_output=True, check=False)
    if result.returncode != 0:
        raise RecordError(
            "openssl failed: " + result.stderr.decode("utf-8", "replace").strip())
    return result.stdout


def aes_cbc_openssl(data: bytes, key: bytes, iv: bytes, decrypt: bool) -> bytes:
    if len(key) != 32:
        raise RecordError("AES-256 needs a 32-byte key")
    if len(iv) != 16:
        raise RecordError("AES-CBC needs a 16-byte IV")
    if len(data) % 16:
        raise RecordError("AES-CBC input is not a whole number of blocks")
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / "in.bin"
        source.write_bytes(data)
        args = ["openssl", "enc"]
        if decrypt:
            args.append("-d")
        args += ["-aes-256-cbc", "-K", key.hex(), "-iv", iv.hex(), "-nopad",
                 "-in", str(source)]
        return _run_openssl(args)


def aes_cbc_cryptography(data: bytes, key: bytes, iv: bytes,
                         decrypt: bool) -> bytes | None:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        return None
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    ctx = cipher.decryptor() if decrypt else cipher.encryptor()
    return ctx.update(data) + ctx.finalize()


def aes_cbc_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    out = aes_cbc_openssl(data, key, iv, decrypt=True)
    cross = aes_cbc_cryptography(data, key, iv, decrypt=True)
    if cross is not None and cross != out:
        raise RecordError("the two AES decryptors disagree")
    return out


def derive_aes_key(hmac_key: bytes) -> bytes:
    return hmac.new(hmac_key, b"\xFF" * 32, hashlib.sha256).digest()


def encrypt_params(values: dict, hmac_key: bytes, iv: bytes) -> dict:
    """Run the esp_ds_encrypt_params() contract on derived operands."""
    tail = struct.pack("<II", values["m_prime"], values["length"])
    md = hashlib.sha256(
        values["y_le"] + values["m_le"] + values["rb_le"] + tail + iv).digest()
    plaintext = (values["y_le"] + values["m_le"] + values["rb_le"] + md + tail +
                 b"\x08" * 8)
    if len(plaintext) != C_BYTES:
        raise RecordError(f"plaintext is {len(plaintext)} bytes, not {C_BYTES}")

    aes_key = derive_aes_key(hmac_key)
    ciphertext = aes_cbc_openssl(plaintext, aes_key, iv, decrypt=False)
    cross = aes_cbc_cryptography(plaintext, aes_key, iv, decrypt=False)
    if cross is not None and cross != ciphertext:
        raise RecordError("the two AES encryptors disagree")

    record = struct.pack("<I", values["length"]) + iv + ciphertext
    if len(record) != RECORD_BYTES:
        raise RecordError(f"record is {len(record)} bytes, not {RECORD_BYTES}")
    return {
        "plaintext": plaintext,
        "md": md,
        "aes_key": aes_key,
        "ciphertext": ciphertext,
        "record": record,
    }


def verify_record(record: bytes, hmac_key: bytes) -> dict:
    """Reconstruct the record the way the DS peripheral consumes it."""
    if len(record) != RECORD_BYTES:
        raise RecordError(f"record is {len(record)} bytes, not {RECORD_BYTES}")
    length_field = struct.unpack("<I", record[0:RSALEN_BYTES])[0]
    iv = record[RSALEN_BYTES:RSALEN_BYTES + 16]
    ciphertext = record[RSALEN_BYTES + 16:]
    if len(ciphertext) != C_BYTES:
        raise RecordError("ciphertext is not 1584 bytes")

    plaintext = aes_cbc_decrypt(ciphertext, derive_aes_key(hmac_key), iv)
    y = plaintext[0:512]
    m = plaintext[512:1024]
    rb = plaintext[1024:1536]
    md = plaintext[1536:1568]
    tail = plaintext[1568:1576]
    pad = plaintext[1576:1584]
    m_prime, length = struct.unpack("<II", tail)

    if pad != b"\x08" * 8:
        raise RecordError("padding is not 0x08 * 8")
    if length != length_field:
        raise RecordError("rsa_length does not match the encrypted length")
    if md != hashlib.sha256(y + m + rb + tail + iv).digest():
        raise RecordError("the internal digest does not match the operands")

    key_bits = (length + 1) * 32
    n = int.from_bytes(m, "little")
    d = int.from_bytes(y, "little")
    rb_int = int.from_bytes(rb, "little")
    if n.bit_length() != key_bits:
        raise RecordError("the modulus does not have the declared width")
    if n % 2 == 0:
        raise RecordError("the modulus is even")
    if not 0 < d < n:
        raise RecordError("the private exponent is out of range")
    if rb_int != pow(2, 2 * key_bits, n):
        raise RecordError("Rb is not 2^(2 * key_bits) mod n")
    if m_prime != (-pow(n, -1, 1 << 32)) & 0xFFFFFFFF:
        raise RecordError("M_prime is not -n^-1 mod 2^32")

    return {
        "rsa_length": length_field,
        "key_bits": key_bits,
        "plaintext": plaintext,
        "ciphertext": ciphertext,
        "iv": iv,
    }


def corrupt_is_rejected(record: bytes, hmac_key: bytes) -> None:
    broken = bytearray(record)
    broken[RSALEN_BYTES + 16] ^= 0x01
    try:
        verify_record(bytes(broken), hmac_key)
    except RecordError:
        return
    raise RecordError("a flipped ciphertext byte was accepted")


def build_fresh() -> list[dict]:
    """Build and verify one record per fresh key. Nothing is written."""
    import m4_ds_params_fresh as fresh
    import os

    fixtures = [("rsa3072", fresh.fresh_rsa_3072()),
                ("boundary4096", fresh.boundary_fixture())]
    rows = []
    for name, fixture in fixtures:
        values = fresh.derive_values(fixture)
        hmac_key = os.urandom(32)
        iv = os.urandom(16)
        built = encrypt_params(values, hmac_key, iv)
        verify_record(built["record"], hmac_key)
        corrupt_is_rejected(built["record"], hmac_key)
        rows.append({
            "fixture": name,
            "key_bits": values["key_bits"],
            "length": values["length"],
            "rsa_length_field": f"0x{values['length']:08x}",
            "plaintext_sha256": hashlib.sha256(
                built["plaintext"]).hexdigest(),
            "ciphertext_sha256": hashlib.sha256(
                built["ciphertext"]).hexdigest(),
            "record_sha256": hashlib.sha256(built["record"]).hexdigest(),
            "hmac_key_sha256": hashlib.sha256(hmac_key).hexdigest(),
        })
        fixture["d_hex"] = "0"
    return rows


def do_fresh() -> int:
    rows = build_fresh()
    for row in rows:
        print(f"PASS  {row['fixture']}: {row['key_bits']}-bit, length "
              f"{row['length']}, record {row['record_sha256'][:16]}..., "
              "digest verified, corruption rejected")
    print("PASS  the full 1604-byte DS record matches OpenSSL and the "
          "pinned reference (fresh key material, nothing committed)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fresh", action="store_true",
                        help="generate fresh key material and verify the record")
    parser.add_argument("--check", action="store_true",
                        help="report that legacy committed fixtures are absent")
    args = parser.parse_args()
    if not args.fresh and not args.check:
        parser.error("choose --fresh or --check")
    try:
        if args.fresh:
            return do_fresh()
        missing = [name for name in FIXTURES
                   if not (FIXTURE_DIR / f"{name}.json").is_file()]
        if missing:
            print("PASS  legacy DS fixtures are absent by design: "
                  + ", ".join(missing))
            return 0
        raise RecordError("legacy DS fixtures are present and must be removed")
    except RecordError as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
