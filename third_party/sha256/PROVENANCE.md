# Vendored SHA-256 provenance

This directory contains one pinned copy of the SHA-256 and HMAC-SHA256
implementation used by the security host probes. There is intentionally a
single copy in this repository.

- Origin repository: `dhruvkotian/esp32s3-llm-runtime`
- Origin commit: `9395961150a1a5996fcfedbb32d883e7a90401fb`
- Source path: `host/port_fakes/sha256.c`
- Source path: `host/port_fakes/sha256.h`
- Licence: GPL-3.0-only (SPDX header retained)
- Purpose: independent host oracle for DS parameter and record tests, and the
  hash used by the provider conformance tests. It is test support, not a
  product crypto provider.

Duplication is deliberate so that this repository builds on its own with no
relative include into an external tree. The differential regression in
`tests/sha256_diff_test.c` compares this copy against a reference
implementation when a pinned reference checkout is supplied through
`REFERENCE_TREE`. It never includes external headers by relative path.

The source digests are recorded in `SHA256SUMS`. The NIST and RFC known-answer
vectors are recorded in `NIST-VECTORS.txt` and executed by
`tests/sha256_kat_test.c`.
