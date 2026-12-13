#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Run the pinned Espressif DS parameter function against fresh material.

The host gate `check_m4_ds_params.sh` proves the C converter matches a vector
header generated on the same run. This script closes the loop the other way: it
fetches the exact reference source at the pinned commit, executes its own
`calculate_rsa_ds_params` and `number_as_bytes`, and checks that the 1584-byte
plaintext parameter block matches the operands derived by
`tools/m4_ds_params_fresh.py`.

Every run generates a new RSA-3072 key and a new AES-256 key. Nothing is read
from a committed fixture and nothing is written back into the tree. The legacy
legacy fixed HMAC key and the legacy fixed RSA fixture are not used and
must not return.

Only three things are substituted, because the reference is a host tool:

  - the RSA key object, because the generator holds n and d without p and q.
    The shim exposes key_size, private_numbers().d and public_key().
  - `load_private_key`, to return that shim.
  - the AES cipher. The plaintext pass uses an identity transform so the
    function returns the block `p` it built. The encrypted pass uses the real
    AES-256-CBC cipher, so the function returns the record that `esp_ds_sign()`
    consumes.

The reference is pinned to a commit. This script needs network access, so it is
not part of the offline gate.

  python3 tools/m4_ds_params_reference_run.py
  python3 tools/m4_ds_params_reference_run.py --record build/fresh/reference-run.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

import m4_ds_params_fresh as fresh  # noqa: E402

FIXTURES = ["rsa3072", "boundary4096"]

REFERENCE = {
    "repo": "espressif/esp_secure_cert_mgr",
    "commit": "59cb5cce6c63424735393fbbe867b978a69d8cad",
    "path": "tools/esp_secure_cert/configure_ds.py",
    "function": "calculate_rsa_ds_params",
}
URL = ("https://raw.githubusercontent.com/"
       f"{REFERENCE['repo']}/{REFERENCE['commit']}/{REFERENCE['path']}")

MANIFEST = {"esp32s3": [1024, 2048, 3072, 4096]}
MAX_BYTES = 512


def fetch_reference() -> str:
    try:
        with urllib.request.urlopen(URL, timeout=30) as response:
            return response.read().decode("utf-8")
    except Exception as exc:  # noqa: BLE001 - report the URL and the reason
        raise SystemExit(f"FAIL  could not fetch {URL}: {exc}")


def extract(text: str, name: str) -> str:
    lines = text.split("\n")
    start = next((i for i, line in enumerate(lines)
                  if line.startswith(f"def {name}")), None)
    if start is None:
        raise SystemExit(f"FAIL  the reference does not define {name}")
    end = next((i for i in range(start + 1, len(lines))
                if lines[i].startswith("def ")), len(lines))
    return "\n".join(lines[start:end])


def build_namespace(text: str, real_aes: bool = False):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.utils import int_to_bytes
    import hmac

    class PublicNumbers:
        def __init__(self, n):
            self.n = n
            self.e = 65537

    class PublicKey:
        def __init__(self, n):
            self._numbers = PublicNumbers(n)

        def public_numbers(self):
            return self._numbers

    class PrivateNumbers:
        def __init__(self, d):
            self.d = d

    class ShimKey:
        def __init__(self, n, d):
            self._n = n
            self._d = d

        @property
        def key_size(self):
            return self._n.bit_length()

        def private_numbers(self):
            return PrivateNumbers(self._d)

        def public_key(self):
            return PublicKey(self._n)

    class IdentityEncryptor:
        def update(self, data):
            return data

        def finalize(self):
            return b""

    class IdentityCipher:
        def __init__(self, *args, **kwargs):
            pass

        def encryptor(self):
            return IdentityEncryptor()

    namespace = {
        "rsa": type("RsaModule", (), {"RSAPrivateKey": ShimKey}),
        "os": os,
        "sys": sys,
        "hashlib": hashlib,
        "hmac": hmac,
        "struct": struct,
        "int_to_bytes": int_to_bytes,
        "Cipher": Cipher if real_aes else IdentityCipher,
        "algorithms": algorithms,
        "modes": modes,
        "supported_key_size_rsa": MANIFEST,
        "load_private_key": lambda key, password: {"key_instance": key},
    }
    source = (extract(text, "number_as_bytes") + "\n\n" +
              extract(text, "calculate_rsa_ds_params"))
    exec(source, namespace)  # noqa: S102 - executing the pinned reference
    return namespace, ShimKey


def check_fixture(namespace, shim_key, name: str, fixture: dict,
                  values: dict, aes_key: bytes, iv: bytes,
                  real_aes: bool = False) -> dict:
    n = int(fixture["n_hex"], 16)
    d = int(fixture["d_hex"], 16)
    key_size = n.bit_length()

    real_urandom = os.urandom
    os.urandom = lambda count: iv[:count]
    try:
        block, got_iv, returned_size = namespace["calculate_rsa_ds_params"](
            shim_key(n, d), None, aes_key, "esp32s3")
    finally:
        os.urandom = real_urandom

    if returned_size != key_size:
        raise SystemExit(f"FAIL  {name}: reference returned size {returned_size}")
    if got_iv != iv:
        raise SystemExit(f"FAIL  {name}: reference did not use the run IV")
    if len(block) != 1584:
        raise SystemExit(f"FAIL  {name}: block is {len(block)} bytes, not 1584")

    if real_aes:
        record = struct.pack("<I", values["length"]) + got_iv + block
        return {
            "fixture": name,
            "key_bits": key_size,
            "length": values["length"],
            "ciphertext_sha256": hashlib.sha256(block).hexdigest(),
            "record_bytes": len(record),
            "record_sha256": hashlib.sha256(record).hexdigest(),
        }

    y, m, rb = block[:512], block[512:1024], block[1024:1536]
    md, tail, pad = block[1536:1568], block[1568:1576], block[1576:1584]
    m_prime, length = struct.unpack("<II", tail)
    if len(y) != 512 or len(m) != 512 or len(rb) != 512:
        raise SystemExit(f"FAIL  {name}: operand storage is not 512 bytes")
    operation_words = length + 1
    if operation_words * 32 != key_size:
        raise SystemExit(f"FAIL  {name}: length does not encode the key width")
    if operation_words > 128:
        raise SystemExit(f"FAIL  {name}: operation length exceeds the storage")
    if y != values["y_le"]:
        raise SystemExit(f"FAIL  {name}: Y differs from the derived operand")
    if m != values["m_le"]:
        raise SystemExit(f"FAIL  {name}: M differs from the derived operand")
    if rb != values["rb_le"]:
        raise SystemExit(f"FAIL  {name}: Rb differs from the derived operand")
    if m_prime != values["m_prime"] or length != values["length"]:
        raise SystemExit(f"FAIL  {name}: M_prime or length differs")
    if hashlib.sha256(y + m + rb + tail).digest() != \
            values["operand_sha256"]:
        raise SystemExit(f"FAIL  {name}: operand digest differs")
    if pad != b"\x08" * 8:
        raise SystemExit(f"FAIL  {name}: padding is not 0x08 * 8")
    if md != hashlib.sha256(y + m + rb + tail + iv).digest():
        raise SystemExit(f"FAIL  {name}: the internal digest is inconsistent")

    return {
        "fixture": name,
        "key_bits": key_size,
        "storage_bits": 4096,
        "storage_bytes": 512,
        "operation_bits": key_size,
        "operation_words": length + 1,
        "length": length,
        "padding_words": 128 - (length + 1),
        "m_prime": f"0x{m_prime:08x}",
        "block_bytes": len(block),
        "block_sha256": hashlib.sha256(block).hexdigest(),
        "operand_sha256": hashlib.sha256(y + m + rb + tail).hexdigest(),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", type=Path,
                        help="write a public hash record to this path")
    args = parser.parse_args()

    fixtures = {
        "rsa3072": fresh.fresh_rsa_3072(),
        "boundary4096": fresh.boundary_fixture(),
    }
    derived = {name: fresh.derive_values(item)
               for name, item in fixtures.items()}

    text = fetch_reference()
    reference_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    namespace, shim_key = build_namespace(text)

    aes_key = os.urandom(32)
    iv = os.urandom(16)

    rows = [check_fixture(namespace, shim_key, name, fixtures[name],
                          derived[name], aes_key, iv)
            for name in FIXTURES]
    for row in rows:
        print(f"PASS  {row['fixture']}: {row['key_bits']}-bit operation in "
              f"{row['storage_bits']}-bit storage, {row['block_bytes']} bytes, "
              f"length {row['length']}, {row['padding_words']} padding words, "
              f"M_prime {row['m_prime']}")

    print(f"PASS  the exact pinned {REFERENCE['repo']}@"
          f"{REFERENCE['commit']} function reproduces every fresh operand")

    aes_namespace, aes_shim = build_namespace(text, real_aes=True)
    encrypted_rows = [
        check_fixture(aes_namespace, aes_shim, name, fixtures[name],
                      derived[name], aes_key, iv, real_aes=True)
        for name in FIXTURES
    ]
    for row in encrypted_rows:
        print(f"PASS  {row['fixture']}: real AES-256-CBC record, "
              f"{row['record_bytes']} bytes, "
              f"record sha256 {row['record_sha256']}")

    print("PASS  every record is 1604 bytes and carries a fresh key")

    if args.record is not None:
        record = {
            "schema": "m4-ds-reference-run/v1",
            "reference": REFERENCE,
            "reference_source_sha256": reference_sha,
            "fresh": True,
            "note": "Public hashes only. No key material is recorded.",
            "plaintext": rows,
            "encrypted": encrypted_rows,
        }
        args.record.parent.mkdir(parents=True, exist_ok=True)
        args.record.write_text(
            json.dumps(record, indent=2, sort_keys=True) + "\n")
        print(f"wrote public hash record {args.record}")

    # Best-effort scrub of the private exponents held in memory.
    for fixture in fixtures.values():
        if len(fixture.get("d_hex", "")) > 8:
            fixture["d_hex"] = "0"
    return 0


if __name__ == "__main__":
    sys.exit(main())
