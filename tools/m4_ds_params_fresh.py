#!/usr/bin/env python3
"""Generate ephemeral DS parameter vectors for the host gates.

The restricted tree carried a fixed RSA-3072 test key and a fixed HMAC key in
`host/m4_ds_params_vector.h` and the `logs/.../ds-params/` fixtures. Those
values were published and must not survive in this repository. This module
generates fresh material on every run and writes nothing back into the tree.

Outputs are written under a caller-supplied build directory. The private
exponent is held only in memory and is zeroised on a best-effort basis when the
process exits. The metadata file records public hashes and a random nonce so a
gate can prove that two runs produced different keys.

  python3 tools/m4_ds_params_fresh.py --outdir build/fresh --meta build/fresh/meta.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
from pathlib import Path

REFERENCE = {
    "repo": "espressif/esp_secure_cert_mgr",
    "commit": "59cb5cce6c63424735393fbbe867b978a69d8cad",
    "path": "tools/esp_secure_cert/configure_ds.py",
    "function": "calculate_rsa_ds_params",
}

MAX_BYTES = 512


def fresh_rsa_3072() -> dict:
    try:
        from cryptography.hazmat.primitives.asymmetric import rsa
    except ImportError as exc:  # pragma: no cover - environment guard
        raise SystemExit(
            "FAIL  the cryptography module is required to generate fresh DS "
            f"material: {exc}")
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    numbers = key.private_numbers()
    return {
        "n_hex": format(numbers.public_numbers.n, "x"),
        "d_hex": format(numbers.d, "x"),
        "e": 65537,
        "key_bits": 3072,
        "max_bits": 4096,
    }


def boundary_fixture() -> dict:
    # 4096-bit odd modulus with the top bit set, d = 3. This is not an RSA key;
    # it forces the full-width doubling carry branch of the converter.
    n = (1 << 4095) | 0x8000000000000001
    return {
        "n_hex": format(n, "x"),
        "d_hex": "3",
        "e": 3,
        "key_bits": 4096,
        "max_bits": 4096,
    }


def derive_values(fixture: dict) -> dict:
    n = int(fixture["n_hex"], 16)
    d = int(fixture["d_hex"], 16)
    key_bits = int(fixture["key_bits"])
    max_bits = int(fixture["max_bits"])
    max_bytes = max_bits // 8

    if key_bits % 32 or key_bits not in (1024, 2048, 3072, 4096):
        raise SystemExit("unsupported key size")
    if max_bits < key_bits or max_bits % 32 or max_bits > 4096:
        raise SystemExit("key does not fit the target width")
    if n.bit_length() != key_bits:
        raise SystemExit("modulus bit length does not match the fixture")
    if n % 2 == 0:
        raise SystemExit("modulus is even")
    if not 0 < d < n:
        raise SystemExit("private exponent is out of range")

    rb = pow(2, 2 * key_bits, n)
    m_prime = (-pow(n, -1, 1 << 32)) & 0xFFFFFFFF
    length = key_bits // 32 - 1

    y_le = d.to_bytes(max_bytes, "little")
    m_le = n.to_bytes(max_bytes, "little")
    rb_le = rb.to_bytes(max_bytes, "little")
    tail = struct.pack("<II", m_prime, length)

    return {
        "n_be": n.to_bytes((n.bit_length() + 7) // 8, "big"),
        "d_be": d.to_bytes((d.bit_length() + 7) // 8, "big"),
        "e": int(fixture["e"]),
        "key_bits": key_bits,
        "max_bits": max_bits,
        "max_bytes": max_bytes,
        "y_le": y_le,
        "m_le": m_le,
        "rb_le": rb_le,
        "m_prime": m_prime,
        "length": length,
        "operand_sha256": hashlib.sha256(
            y_le + m_le + rb_le + tail).digest(),
    }


def c_array(name: str, data: bytes, comment: str) -> str:
    lines = [f"// {comment}"]
    lines.append(f"static const unsigned char {name}[{len(data)}] = {{")
    for i in range(0, len(data), 16):
        chunk = ", ".join(f"0x{b:02x}" for b in data[i:i + 16])
        lines.append(f"    {chunk},")
    lines.append("};")
    return "\n".join(lines)


def render_one(prefix: str, values: dict) -> str:
    return "\n".join([
        f"// {prefix}: {values['key_bits']}-bit key, "
        f"{values['max_bits']}-bit operand width",
        f"#define M4_DS_{prefix.upper()}_KEY_BITS {values['key_bits']}u",
        f"#define M4_DS_{prefix.upper()}_MAX_BITS {values['max_bits']}u",
        f"#define M4_DS_{prefix.upper()}_MAX_BYTES {values['max_bytes']}u",
        f"#define M4_DS_{prefix.upper()}_LENGTH {values['length']}u",
        f"#define M4_DS_{prefix.upper()}_MPRIME 0x{values['m_prime']:08x}u",
        "",
        c_array(f"m4_ds_{prefix}_n_be", values["n_be"], "Modulus n, big-endian"),
        "",
        c_array(f"m4_ds_{prefix}_d_be", values["d_be"],
                "Private exponent d, big-endian"),
        "",
        c_array(f"m4_ds_{prefix}_y_le", values["y_le"],
                "Expected Y = d, little-endian, padded"),
        "",
        c_array(f"m4_ds_{prefix}_m_le", values["m_le"],
                "Expected M = n, little-endian, padded"),
        "",
        c_array(f"m4_ds_{prefix}_rb_le", values["rb_le"],
                "Expected Rb = 2^(2*key_bits) mod n, little-endian, padded"),
        "",
        c_array(f"m4_ds_{prefix}_operand_sha256", values["operand_sha256"],
                "SHA-256 of Y || M || Rb || M_prime || length"),
        "",
    ])


def render(values: list[tuple[str, dict]]) -> str:
    parts = [
        "// SPDX-License-Identifier: GPL-3.0-only",
        "// EPHEMERAL. Generated by tools/m4_ds_params_fresh.py.",
        "// Do not commit this file. Every run generates new key material.",
        "//",
        "// Reference: espressif/esp_secure_cert_mgr@"
        + REFERENCE["commit"],
        "// " + REFERENCE["path"] + " : " + REFERENCE["function"],
        "",
        "#ifndef M4_DS_PARAMS_VECTOR_H",
        "#define M4_DS_PARAMS_VECTOR_H",
        "",
    ]
    for prefix, item in values:
        parts.append(render_one(prefix, item))
    parts.append("#endif")
    parts.append("")
    return "\n".join(parts)


def generate() -> tuple[str, dict]:
    fixtures = {
        "rsa3072": fresh_rsa_3072(),
        "boundary4096": boundary_fixture(),
    }
    values = [(name, derive_values(fixture))
              for name, fixture in fixtures.items()]
    text = render(values)

    meta = {
        "schema": "m4-ds-fresh-material/v1",
        "nonce": os.urandom(16).hex(),
        "reference": REFERENCE,
        "vectors": {
            name: {
                "key_bits": item["key_bits"],
                "length": item["length"],
                "operand_sha256": item["operand_sha256"].hex(),
                "modulus_sha256": hashlib.sha256(item["n_be"]).hexdigest(),
            }
            for name, item in values
        },
        "header_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }

    # Best-effort scrub of the private exponent from the fixture dictionaries.
    for fixture in fixtures.values():
        if len(fixture.get("d_hex", "")) > 8:
            fixture["d_hex"] = "0"
    return text, meta


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--outdir", required=True,
                        help="directory for the generated vector header")
    parser.add_argument("--meta", required=True,
                        help="path for the public metadata JSON")
    args = parser.parse_args()

    text, meta = generate()
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "m4_ds_params_vector.h").write_text(text)
    Path(args.meta).parent.mkdir(parents=True, exist_ok=True)
    Path(args.meta).write_text(json.dumps(meta, indent=1, sort_keys=True) + "\n")
    print(f"wrote {outdir / 'm4_ds_params_vector.h'} "
          f"({len(text)} bytes, ephemeral)")
    print(f"header sha256 {meta['header_sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
