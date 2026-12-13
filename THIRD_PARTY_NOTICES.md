# Third-party notices

This repository redistributes no third-party source code. It depends on
third-party material at build time and it vendors one file pair that was
written inside the same project.

## Vendored by this repository

### third_party/sha256/sha256.c and sha256.h

- Origin: `dhruvkotian/esp32s3-llm-runtime`, commit
  `9395961150a1a5996fcfedbb32d883e7a90401fb`, path `host/port_fakes/sha256.c`
  and `host/port_fakes/sha256.h`.
- Licence: GPL-3.0-only, with the SPDX header retained.
- Purpose: host test oracle for SHA-256, HMAC-SHA256 and the differential
  regression against the pinned runtime implementation. It is test support,
  not a product cryptography provider.
- Digests: `third_party/sha256/SHA256SUMS`.
- Provenance, purpose and the NIST and RFC 4231 vectors:
  `third_party/sha256/PROVENANCE.md`, `third_party/sha256/NIST-VECTORS.txt`
  and `docs/SHA256-VENDOR.md`.

This is first-party code that is kept in a vendored location so the security
repository builds without a relative include into the runtime tree. The runtime
keeps its own copy.

## Build-time dependencies, not redistributed

### ESP-IDF

The components, examples and test applications are ESP-IDF projects. ESP-IDF
is licensed by Espressif Systems under the Apache License 2.0 and is not
included in this repository. Build-time headers and libraries come from the
ESP-IDF installation that the operator selects. `idf.py` and the esptool and
espefuse commands are part of that installation.

### Python packages

Host tooling imports the following packages when the relevant gates run. They
are installed by the operator or by CI and are not redistributed here:

- `cryptography` (Apache License 2.0 or BSD 3-Clause, depending on the
  distribution)
- `pyserial` (BSD 3-Clause) for serial capture tools
- the Python standard library

Host gates that need `cryptography` report the gap instead of faking a pass.
The provider, SHA-256 vendor and DS regeneration gates do not need it.

### OpenSSL

Several host gates cross-check AES-256-GCM or RSA against the system OpenSSL
library through the `libcrypto` development headers. OpenSSL is licensed under
the Apache License 2.0 and is not redistributed here. When the headers are
absent the affected cross-check is reported as unavailable rather than passed.

## Evidence records

The files under `logs/` are evidence and fixture records produced by this
project. They include public test keys and signed qualification images. They
contain no production private key, no key ceremony transcript and no
unredacted board identifier. Public keys and signed images are published only
when they were already public before the migration; see `MIGRATION-MAP.md` for
the per-path classification and prior-publication flag.
