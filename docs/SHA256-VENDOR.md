# Vendored SHA-256

One copy of SHA-256 and HMAC-SHA256 lives in `third_party/sha256/`. There is
intentionally no second copy and no relative include into an external tree.

## What is vendored

- `third_party/sha256/sha256.c`
- `third_party/sha256/sha256.h`
- `third_party/sha256/SHA256SUMS`
- `third_party/sha256/PROVENANCE.md`
- `third_party/sha256/NIST-VECTORS.txt`

The source is a pinned host test implementation:

- Origin repository: `dhruvkotian/esp32s3-llm-runtime`
- Origin commit: `9395961150a1a5996fcfedbb32d883e7a90401fb`
- Source paths: `host/port_fakes/sha256.c` and `host/port_fakes/sha256.h`
- Source digests:

```text
aea8d1cb360cd532f01d88cf3d34b91d5585ce92a288895815e4f8816819ee92  sha256.c
bd186c35612386cbc2a2beeb03abc427df46957f3e5e053bf0f280c9fa563f4c  sha256.h
```

- Licence: GPL-3.0-only. The SPDX header is retained.

## Why it is vendored

The security host probes and the provider conformance tests need an
independent SHA-256 and HMAC-SHA256 oracle. Vendoring one pinned copy keeps the
security repository self-contained: the build has no external source
dependency and no relative include into another tree. Duplication against a
consumer tree is deliberate and bounded to this one file pair.

## What it is not

It is test support, not a product cryptography provider. Device code must use
the ESP-IDF hardware or mbedTLS primitives that the component or test
application selects. No shipped firmware links `third_party/sha256/` as its
cryptographic backend.

## Verification

`host/check_sha256_vendor.sh` performs four checks:

1. The digests in `SHA256SUMS` match the files.
2. The NIST and RFC 4231 known-answer vectors in
   `tests/sha256_kat_test.c` pass against the vendored copy.
3. The vendor tree contains exactly one copy of the implementation.
4. When `REFERENCE_TREE` points at a pinned reference checkout, the
   differential regression in `tests/sha256_diff_test.c` compares the vendored
   copy with the reference implementation over fixed and random inputs. The
   regression reads the reference source file but includes no external header
   by relative path.

The differential regression is optional because this repository must build
without an external checkout present. When the reference tree is supplied, a
difference fails the gate.

## Updating the copy

An update is a reviewed change:

1. Change the pinned source commit in `PROVENANCE.md`.
2. Replace `sha256.c` and `sha256.h` from that commit without local edits.
3. Regenerate `SHA256SUMS`.
4. Re-run `host/check_sha256_vendor.sh` with and without `REFERENCE_TREE`.

Never edit the vendored files in place. Never add a second copy for a new
probe; point the probe at `third_party/sha256/`.
