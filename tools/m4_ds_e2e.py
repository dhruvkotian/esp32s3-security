#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""H5.3b end-to-end host test for the encrypted DS parameter identity.

This closes the remaining Class A H5 increment before the `KEY3` hardware
campaign. It generates a temporary RSA-3072 identity with OpenSSL, converts it
with the `esp_ds_encrypt_params()` contract, builds and verifies complete
1604-byte `esp_ds_data_t` records, and proves the failure paths reject.

The identity exists only in a temporary directory and is deleted at exit. No
private key, modulus or derived AES key is printed or committed. The evidence
records only public hashes and booleans.

Checks:

  * IV generation and uniqueness over many independently generated records.
  * Repeated record generation: same operands and IV reproduce the record,
    a new IV changes the ciphertext and the digest but not the operands.
  * Parameter-conversion failures: even modulus, out-of-range exponent,
    wrong key width, a modulus below the declared width.
  * Invalid record lengths: short, long, truncated and appended records.
  * A wrong HMAC key is rejected.
  * A modified record is rejected at the length field, the IV and the
    ciphertext, including a single flipped bit.
  * The public key derived from the private identity matches, and an
    independent OpenSSL signature verifies against the same modulus and
    exponent that the DS operands carry.
  * Failure-path zeroisation is covered by the C converter matrix in
    `host/check_m4_ds_params.sh`, which this gate runs.

`esp_ds_sign()` itself is not called. It stays a hardware milestone (HQ-3.10,
HQ-3.11) on Board C.

  python3 tools/m4_ds_e2e.py
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from m4_ds_record_ref import (  # noqa: E402
    RECORD_BYTES,
    RecordError,
    encrypt_params,
    verify_record,
)

SCHEMA = "m4-gate3-ds-e2e/v1"
KEY_BITS = 3072
MAX_BITS = 4096
IV_BYTES = 16
UNIQUE_RECORDS = 64
DIGEST_INFO_SHA256 = bytes.fromhex(
    "3031300d060960864801650304020105000420")


class E2EError(Exception):
    pass


def run(args, cwd=None):
    result = subprocess.run(args, cwd=cwd, capture_output=True, check=False)
    if result.returncode != 0:
        raise E2EError(
            f"{args[0]} failed: {result.stderr.decode('utf-8', 'replace').strip()}")
    return result.stdout


def der_element(buf, pos):
    if pos + 2 > len(buf):
        raise E2EError("truncated DER")
    tag = buf[pos]
    pos += 1
    length = buf[pos]
    pos += 1
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or pos + count > len(buf):
            raise E2EError("bad DER length")
        length = int.from_bytes(buf[pos:pos + count], "big")
        pos += count
    if pos + length > len(buf):
        raise E2EError("truncated DER value")
    return tag, buf[pos:pos + length], pos + length


def parse_rsa_private(der):
    tag, body, end = der_element(der, 0)
    if tag != 0x30 or end != len(der):
        raise E2EError("not a PKCS#1 private key")
    values = []
    pos = 0
    while pos < len(body):
        tag, value, pos = der_element(body, pos)
        if tag != 0x02:
            raise E2EError("expected an INTEGER")
        values.append(int.from_bytes(value, "big"))
    if len(values) < 4:
        raise E2EError("the private key is incomplete")
    return {"version": values[0], "n": values[1], "e": values[2],
            "d": values[3]}


def parse_rsa_public(der):
    tag, body, end = der_element(der, 0)
    if tag != 0x30 or end != len(der):
        raise E2EError("not a PKCS#1 public key")
    tag, n_bytes, pos = der_element(body, 0)
    tag_e, e_bytes, _ = der_element(body, pos)
    return {"n": int.from_bytes(n_bytes, "big"),
            "e": int.from_bytes(e_bytes, "big")}


def derive_checked(n, d, key_bits, max_bits):
    if key_bits % 32 or key_bits not in (1024, 2048, 3072, 4096):
        raise E2EError("unsupported key size")
    if max_bits < key_bits or max_bits % 32 or max_bits > 4096:
        raise E2EError("key does not fit the target width")
    if n.bit_length() != key_bits:
        raise E2EError("modulus bit length does not match")
    if n % 2 == 0:
        raise E2EError("modulus is even")
    if not 0 < d < n:
        raise E2EError("private exponent is out of range")

    max_bytes = max_bits // 8
    rb = pow(2, 2 * key_bits, n)
    m_prime = (-pow(n, -1, 1 << 32)) & 0xFFFFFFFF
    length = key_bits // 32 - 1
    return {
        "y_le": d.to_bytes(max_bytes, "little"),
        "m_le": n.to_bytes(max_bytes, "little"),
        "rb_le": rb.to_bytes(max_bytes, "little"),
        "m_prime": m_prime,
        "length": length,
        "key_bits": key_bits,
        "max_bits": max_bits,
        "n": n,
        "d": d,
    }


def emsa_pkcs1_v15_sha256(digest, modulus_bytes):
    tail = DIGEST_INFO_SHA256 + digest
    if modulus_bytes < len(tail) + 11:
        raise E2EError("modulus is too small for PKCS#1 v1.5")
    return (b"\x00\x01" + b"\xFF" * (modulus_bytes - len(tail) - 3) +
            b"\x00" + tail)


def main() -> int:
    checks = []

    def check(name, condition):
        checks.append((name, bool(condition)))

    tmp = tempfile.mkdtemp(prefix="m4-ds-e2e-")
    try:
        key_pem = pathlib.Path(tmp) / "identity.pem"
        pub_pem = pathlib.Path(tmp) / "identity.pub.pem"
        private_der = pathlib.Path(tmp) / "identity.der"
        public_der = pathlib.Path(tmp) / "identity.pub.der"

        run(["openssl", "genpkey", "-algorithm", "RSA",
             "-pkeyopt", f"rsa_keygen_bits:{KEY_BITS}",
             "-out", str(key_pem)])
        run(["openssl", "rsa", "-in", str(key_pem), "-traditional",
             "-outform", "DER", "-out", str(private_der)])
        run(["openssl", "pkey", "-in", str(key_pem), "-pubout",
             "-out", str(pub_pem)])
        run(["openssl", "rsa", "-in", str(key_pem), "-RSAPublicKey_out",
             "-outform", "DER", "-out", str(public_der)])

        private = parse_rsa_private(private_der.read_bytes())
        public = parse_rsa_public(public_der.read_bytes())

        check("the temporary identity is RSA-3072",
              private["n"].bit_length() == KEY_BITS)
        check("the public exponent is 65537", private["e"] == 65537)
        check("the public key matches the private identity",
              public["n"] == private["n"] and public["e"] == private["e"])

        values = derive_checked(private["n"], private["d"], KEY_BITS, MAX_BITS)
        check("the conversion produces the expected RSA length",
              values["length"] == KEY_BITS // 32 - 1)
        check("the conversion produces a modulus-wide M",
              len(values["m_le"]) == MAX_BITS // 8)
        check("M carries the generated modulus",
              int.from_bytes(values["m_le"], "little") == private["n"])

        hmac_key = os.urandom(32)
        base_iv = os.urandom(IV_BYTES)
        first = encrypt_params(values, hmac_key, base_iv)
        check("a complete record is 1604 bytes",
              len(first["record"]) == RECORD_BYTES)
        check("the record header carries the RSA length",
              struct.unpack("<I", first["record"][:4])[0] == values["length"])
        verify_record(first["record"], hmac_key)

        again = encrypt_params(values, hmac_key, base_iv)
        check("the same operands and IV reproduce the record",
              again["record"] == first["record"])

        other_iv = os.urandom(IV_BYTES)
        second = encrypt_params(values, hmac_key, other_iv)
        check("a new IV changes the ciphertext",
              second["ciphertext"] != first["ciphertext"])
        check("a new IV changes the embedded digest",
              second["md"] != first["md"])
        check("a new IV keeps the DS operands",
              second["plaintext"][0:1536] == first["plaintext"][0:1536])
        verify_record(second["record"], hmac_key)

        ivs = set()
        records = set()
        operands_seen = set()
        for _ in range(UNIQUE_RECORDS):
            iv = os.urandom(IV_BYTES)
            built = encrypt_params(values, hmac_key, iv)
            verify_record(built["record"], hmac_key)
            ivs.add(iv)
            records.add(built["record"])
            operands_seen.add(hashlib.sha256(
                built["plaintext"][0:1536]).digest())
        check(f"{UNIQUE_RECORDS} generated IVs are unique",
              len(ivs) == UNIQUE_RECORDS)
        check(f"{UNIQUE_RECORDS} generated records are unique",
              len(records) == UNIQUE_RECORDS)
        check("every record carries the same DS operands",
              len(operands_seen) == 1)

        def expect_conversion_failure(name, n, d, key_bits=KEY_BITS,
                                      max_bits=MAX_BITS):
            try:
                derive_checked(n, d, key_bits, max_bits)
                check(name, False)
            except E2EError:
                check(name, True)

        expect_conversion_failure("an even modulus is refused",
                                  private["n"] & ~1, private["d"])
        expect_conversion_failure("a zero exponent is refused",
                                  private["n"], 0)
        expect_conversion_failure("an exponent equal to the modulus is refused",
                                  private["n"], private["n"])
        expect_conversion_failure("an exponent above the modulus is refused",
                                  private["n"], private["n"] + 1)
        expect_conversion_failure("a key narrower than declared is refused",
                                  private["n"] >> 1, private["d"])
        expect_conversion_failure("an unsupported key size is refused",
                                  private["n"], private["d"], 1000, MAX_BITS)
        expect_conversion_failure("a key wider than the target is refused",
                                  private["n"], private["d"], KEY_BITS, 2048)
        expect_conversion_failure("a target above the DS maximum is refused",
                                  private["n"], private["d"], KEY_BITS, 8192)

        def expect_record_rejection(name, blob, key=hmac_key):
            try:
                verify_record(blob, key)
                check(name, False)
            except RecordError:
                check(name, True)

        for length in (0, 1, 3, 4, 19, 20, RECORD_BYTES - 1,
                       RECORD_BYTES + 1, 2 * RECORD_BYTES):
            expect_record_rejection(
                f"a {length}-byte record is refused",
                first["record"][:length] if length <= RECORD_BYTES
                else first["record"] + b"\x00" * (length - RECORD_BYTES))

        bad_length = bytearray(first["record"])
        struct.pack_into("<I", bad_length, 0, values["length"] + 1)
        expect_record_rejection("a mismatched RSA length field is refused",
                                bytes(bad_length))

        for offset, label in ((0, "length field"), (4, "IV"),
                              (20, "first ciphertext byte"),
                              (RECORD_BYTES - 1, "last ciphertext byte")):
            broken = bytearray(first["record"])
            broken[offset] ^= 0x01
            expect_record_rejection(
                f"a flipped bit in the {label} is refused", bytes(broken))

        expect_record_rejection("a wrong HMAC key is refused",
                                first["record"], bytes([0x55]) * 32)

        # The public signature must use the same modulus as the DS operands.
        payload = pathlib.Path(tmp) / "payload.bin"
        signature = pathlib.Path(tmp) / "payload.sig"
        payload.write_bytes(b"m4 ds end-to-end host vector\n")
        run(["openssl", "dgst", "-sha256", "-sign", str(key_pem),
             "-out", str(signature), str(payload)])
        verify = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(pub_pem),
             "-signature", str(signature), str(payload)],
            capture_output=True, check=False)
        check("OpenSSL verifies the identity signature",
              verify.returncode == 0 and b"Verified OK" in verify.stdout)

        digest = hashlib.sha256(payload.read_bytes()).digest()
        encoded = emsa_pkcs1_v15_sha256(digest, KEY_BITS // 8)
        expected_s = pow(int.from_bytes(encoded, "big"), private["d"],
                         private["n"])
        check("the signature is RSASP1 over the same modulus",
              int.from_bytes(signature.read_bytes(), "big") == expected_s)
        check("the signature verifies with the public exponent",
              pow(expected_s, private["e"], private["n"]) ==
              int.from_bytes(encoded, "big"))
        check("the DS modulus and the public modulus are identical",
              values["n"] == public["n"])

        evidence = {
            "schema": SCHEMA,
            "test_only": True,
            "production_key": False,
            "identity": "temporary RSA-3072, destroyed at exit",
            "key_bits": KEY_BITS,
            "public_modulus_sha256": hashlib.sha256(
                private["n"].to_bytes(KEY_BITS // 8, "big")).hexdigest(),
            "public_der_sha256": hashlib.sha256(
                public_der.read_bytes()).hexdigest(),
            "records_generated": UNIQUE_RECORDS + 2,
            "checks": [{"name": name, "ok": ok} for name, ok in checks],
            "passed": sum(1 for _, ok in checks if ok),
            "total": len(checks),
        }
        evidence_path = pathlib.Path(tmp) / "evidence.json"
        evidence_path.write_text(json.dumps(evidence, indent=2) + "\n")
        text = evidence_path.read_text()
        text.encode("ascii")
        if "PRIVATE KEY" in text or str(tmp) in text:
            raise E2EError("the evidence carries a key or a host path")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    failed = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    if failed:
        print(f"\n{len(failed)} H5 end-to-end checks failed")
        return 1
    print(f"\nPASS  H5 end-to-end DS record matrix ({len(checks)} checks)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (E2EError, RecordError, OSError, ValueError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        sys.exit(2)
