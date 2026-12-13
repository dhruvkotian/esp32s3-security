# esp32s3-security

Device-security work packages for the ESP32-S3 LLM runtime, split out of
`dhruvkotian/esp32s3-llm-runtime` so that the M4 and H1 to H7 security work can
be reviewed, tested and audited on its own.

This repository owns M4 onward: device trust, cryptographic identity,
provisioning, hardware security, OTA security and the security lifecycle. It
also carries the H1 to H7 hardware work packages as M4 work packages.

The runtime repository keeps M1 to M3: the inference engine, kernels, KV cache,
MoE, model loading, benchmarks, Arduino metadata and the runtime APIs.

## Status

This is a migration in progress. Software and host validation is implemented
and green. Several hardware stages are blocked on boards, a production root
ceremony and an independent witness. The status documents state that
explicitly:

- `docs/M4-I3-REMAINING-WORK.md`
- `docs/M4-I3-STATUS-COMPACTION.md`
- `docs/M4-I3-GATE3-READINESS.md`

Host validation proves host logic. It does not prove that an ESP32-S3 enforces
a hardware protection. Synthetic fixtures exercise validation code and are
labelled as synthetic wherever they appear. No host result is described as a
hardware result.

## Scope

Security owned:

- device identity export and challenge verification
- provisioning records, provisioning state and recovery
- D_UNWRAP key wrapping and the unwrap device port
- security generation, `SECURE_VERSION` and OTA selection
- release authorisation and trust state
- eFuse preflight, first-boot side effects and decommission
- the H3 to H7 evidence packs and run packs

Runtime owned, consumed through the provider interface:

- package authentication, model package verification and model integrity
- secure loader execution and plaintext-release ordering

## Provider interface

`include/esp32s3_security_provider.h` is the canonical provider ABI header.
It lives here now that the split assigns M4 integration to this repository.
The runtime M1 to M3 tree does not carry a copy, and a combined build consumes
this header from here. This repository implements the interface and carries an
ABI test and a pinned digest:

- `include/esp32s3_security_provider.sha256`
- `src/provider/`
- `tests/provider_abi_test.c`
- `host/check_provider_abi.sh`

The real provider and the stub provider are mutually exclusive. The selector
guard rejects a build that enables both, and the duplicate-symbol link test
proves two implementations cannot coexist. The stub fails closed and is
test-only.

`esp32s3_sec_model_key()` documents the ownership and lifetime contract in the
header and in `docs/PROVIDER-CONTRACT.md`: caller-owned output, one
authenticated tile operation per key, plaintext for that operation only,
immediate caller-side zeroisation, no caching, no logging and no
provider-retained pointer. The maximum key length is
`ESP32S3_SEC_MODEL_KEY_MAX`, and a shorter output buffer is rejected before any
plaintext is written.

The host gate proves both provider requirements explicitly:
`make check-provider-exclusion` runs the compile-option check and the negative
duplicate-symbol link test, and `make check-provider-model-key` runs the
maximum-length, short-buffer, zeroisation, no-cache, no-pointer-retention and
one-tile consumer tests. Each claim has a named PASS line in the CI log.

## Vendored SHA-256

One copy of SHA-256 and HMAC-SHA256 lives in `third_party/sha256/`. It is test
support, not a product crypto provider. Provenance, digests, the NIST and RFC
4231 vectors and the differential regression are recorded in
`third_party/sha256/PROVENANCE.md`, `third_party/sha256/SHA256SUMS`,
`third_party/sha256/NIST-VECTORS.txt` and `docs/SHA256-VENDOR.md`.

## Layout

- `components/` security components: provisioning, generation, preflight,
  unwrap port, state port, OTA port and the qualification-only D_SIGN adapter
- `examples/` ESP-IDF examples for the preflight and generation components
- `include/` the pinned provider header and its digest
- `src/provider/` the provider implementation and selector guard
- `test_apps/` ESP-IDF test applications and qualification apps
- `host/` host gates and probes
- `tests/` standalone host tests
- `tools/` host tooling, including fresh DS key generation
- `docs/` design, plan, status, run pack and qualification documents
- `logs/` evidence records, with synthetic fixtures labelled as such

## Host gates

Run from `host/`:

```sh
sh ./check_m4_provisioning.sh
sh ./check_m4_generation.sh
sh ./check_m4_unwrap.sh
sh ./check_m4_dsign.sh
sh ./check_m4_ds_params.sh
sh ./check_m4_ds_record.sh
sh ./check_m4_ds_e2e.sh
sh ./check_provider_abi.sh
sh ./check_sha256_vendor.sh
sh ./check_m4_gate3_readiness.sh
sh ./check_security_gate2.sh
```

`host/check_security_gate2.sh` runs the security half of Gate 2: HQ-2.1,
HQ-2.2, HQ-2.3, HQ-2.5, HQ-2.6 and HQ-2.7. HQ-2.4 and the secure loader are
validated in the runtime repository.

## ESP-IDF build

The test applications are ESP-IDF projects and build for `esp32s3`:

```sh
cd test_apps/m4_power_bench
idf.py set-target esp32s3
idf.py build
```

Components are consumed from `components/` through `EXTRA_COMPONENT_DIRS` in
each application's `CMakeLists.txt`.

## Hardware operations

No eFuse burn, Secure Boot enrolment, flash-encryption activation or other
irreversible operation runs automatically on push or pull request. Hardware
qualification is maintainer-controlled and requires a named operator, an
independent witness and a recorded starting state. See
`docs/M4-I3-HARDWARE-QUALIFICATION.md` and the H2, H3 and H4 to H7 run
documents.

## Test key material

The DS test suite generates fresh RSA-3072 and HMAC key material on every run.
No fixed DS key, record or fixture is committed. `tests/no_legacy_ds_material.sh`
fails on the old fixed DS material by name and by digest. The Gate 3 custody
record under `logs/m4/gate3-readiness/test-keys/` is a clearly synthetic
fixture; it contains placeholder hashes and no key bytes.

## Licence

New first-party code in this repository is GPL-3.0-only. The full text is in
`LICENSE`. Imported files keep their existing licence. Third-party notices are
in `THIRD_PARTY_NOTICES.md`.

## Migration provenance

`MIGRATION-MAP.md` records every imported path with its source repository,
branch and commit, source SHA-256, destination path and SHA-256,
classification, transformation and status. `docs/MIGRATION-POLICY.md` records
the import, exclusion, redaction and exposure rules that were applied.
`make check-doc-links` verifies that every relative link in a tracked document
resolves in this repository.
