# M4-I3 host gates: H4 profiles, H5 end-to-end, H7 lifecycle, first-boot eFuse

Status: **CLASS A HOST EVIDENCE. GATE 3 REMAINS BLOCKED. NO BOARD WAS TOUCHED.**

This note records the four host increments added after the H6 protection-closure
model. Each one is executable and gated in CI. None of them is a hardware
result, a production claim or an authorisation to burn, flash or boot a new
image.

## 1. H4 root-profile enforcement

Tool: `tools/m4_target_baseline.py`. Gate:
`host/check_m4_target_baseline.sh`.

The assembler now enforces five rules that were previously review-only:

| Rule | Behaviour |
|---|---|
| Hard acceptance condition | `ROOT_PROD` plus the public KAT root identifier is always rejected, even with a ceremony id and a matching device observation |
| No silent fallback | A root identifier without a declared profile is rejected; a test-build default is never adopted on the caller's behalf |
| Production policy is not a test default | A build record that declares `test_build` cannot select `ROOT_PROD`, and a recorded default cannot override an explicit declaration |
| Device binding | A declared root must match the observed HMAC block purpose; `ROOT_PROD` requires a `production_active` provisioning observation with the same root digest and block |
| Profile/state consistency | `ROOT_KAT_PUBLIC` and `ROOT_QUAL_EPHEMERAL` are refused on a `production_active` device; `ROOT_PROD` is refused on any other state |

The provisioning observation is a sanitised document with schema
`m4-target-provisioning-state/v1`: state name, HMAC root block, root digest
identifier and identity digest. It carries no secret.

The tool also records a `domain_separation` object. It computes
`K_state = HMAC-SHA256(D_ROOT, "m4/provisioning-state/v1")` and
`K_wrap = HMAC-SHA256(D_ROOT, "m4/unwrap-key/v1")` over a fixed public test
root, asserts the outputs differ, and emits only booleans and domain lengths.
The gate additionally checks that the two C ports use the same domain strings,
the same 32-byte output and the same `D_ROOT` eFuse block (`BLOCK_KEY2`).

A Class A pass here never promotes a Class B production claim. H4.8g still
requires `ROOT_PROD` and the approved ceremony.

## 2. H5 end-to-end identity

Tool: `tools/m4_ds_e2e.py`. Gate: `host/check_m4_ds_e2e.sh`.

The gate generates a temporary RSA-3072 identity with OpenSSL inside a private
temporary directory. The identity is deleted at exit and no key material is
printed or committed. The evidence carries only the public modulus hash, the
public DER hash and boolean check results.

Checks:

- 64 independently generated IVs and 64 records are unique.
- The same operands and IV reproduce the record; a new IV changes the
  ciphertext and the embedded digest but keeps the DS operands.
- Parameter conversion refuses an even modulus, a zero or out-of-range
  exponent, a modulus below the declared width, an unsupported key size and a
  target width above the DS maximum.
- Record lengths 0, 1, 3, 4, 19, 20, 1603, 1605 and 3208 are refused, as is a
  mismatched `rsa_length` field.
- A wrong HMAC key is refused.
- A flipped bit in the length field, the IV, the first ciphertext byte or the
  last ciphertext byte is refused.
- The public key derived from the private identity matches, an OpenSSL
  signature verifies, and the signature equals `RSASP1` over the same modulus
  with `s^e mod n` recovering the encoded digest.
- Failure-path zeroisation is the existing C converter matrix: every refusal
  zeroes the output struct (51 checks).

`esp_ds_sign()` is not called. It remains HQ-3.10 and HQ-3.11 on Board C, after
the `KEY3` burn and protection.

## 3. H7 lifecycle

Probe: `host/m4_h7_lifecycle_probe.c`. Gate:
`host/check_m4_h7_lifecycle.sh`.

The probe links the real pure modules and drives one ordered device history:
factory, qualification-root isolation, production pending, production active,
firmware rollback, model rollback, OTA interruption, corrupted state, factory
retirement, decommission and post-decommission. It runs 111 checks.

The invariant is explicit: a power loss at any provisioning write point, a
failed production write, a missing identity, a corrupted active record or an
uncommitted generation can never present itself as `production_active`.
Recovery adopts or repairs only from the durable identity and never regenerates
it.

H7.9 (`KEY5` decommission) remains the final hardware operation on Board C.
The probe verifies the marker, the single retry, the quarantine rules, the
terminal `G = 16` advance and the residual erase order, but it burns nothing.

## 4. First-boot eFuse side-effect gate

Tool: `tools/m4_efuse_first_boot.py`. Gate:
`host/check_m4_efuse_first_boot.sh`.

The gate is the hard build and provisioning check before a new secure image
boots. It takes two sanitised `espefuse.py summary --format json` captures and
compares the observed delta with the declared delta for one configuration:

| Configuration | Declared delta |
|---|---|
| `first-secure-boot` | `SPI_BOOT_CRYPT_CNT` 0 to 1, `DIS_DOWNLOAD_DCACHE` 0 to 1, `DIS_DOWNLOAD_ICACHE` 0 to 1, nothing else |
| `station-key-provisioning` | Key-block presence for `KEY0`, `KEY1`, `KEY2` and `KEY4`, their purposes, empty-slot revocation, `RD_DIS` and `WR_DIS`, all three JTAG controls |
| `key3-ds-provisioning` | `KEY3` purpose 7 and presence, `RD_DIS` bit 3, `WR_DIS` bits 11 and 26, nothing else |
| `decommission` | `SECURE_VERSION` to `0xFFFF`, `WR_DIS.BLOCK_KEY5` (bit 28), KEY5 marker presence |

Rules:

- Every required field must be present and non-null on both sides.
- A declared `exact` field must start and end at the recorded values.
- A declared `bits` field may change only the named set or clear bits.
- A declared `provisioned` block must start at zero and end non-zero; the value
  is never recorded.
- Every other field present on both sides must be identical. This catches an
  unexpected Secure Download Mode change, an extra revocation, a purpose
  change, a key-block change or an over-burned protection bit.
- A field present on only one side, or null, is unknown and fails.

The checker covers Secure Boot digest handling, `SECURE_BOOT_EN`, Secure
Download Mode stability, JTAG controls, key-slot revocation, read/write
protection, the flash-encryption counter and `SECURE_VERSION`. It never reads a
board, writes an eFuse or runs `espefuse.py`.
