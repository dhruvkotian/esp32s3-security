# Contributing

This repository is a device-security framework for the ESP32-S3. Contributions
are reviewed as security code first and as documentation second.

## Before you start

- Read `docs/ARCHITECTURE.md` and `docs/PROVIDER-CONTRACT.md`.
- Read `docs/M4-I3-HARDWARE-QUALIFICATION.md` before proposing anything that
  touches a board, an eFuse, Secure Boot or flash encryption.
- Do not open a public issue for a suspected vulnerability. Follow
  `SECURITY.md`.

## Build and test

Host requirements:

- a C compiler (`cc`)
- Python 3
- the Python `cryptography` package
- OpenSSL development headers

Run the host suite from `host/`:

```sh
make check-provider-abi
make check-provider-exclusion
make check-provider-model-key
make check-sha256-vendor
make check-legacy-ds
make check-m4-docs
make check-doc-links
```

The full gate list is in `docs/M4-I3-HOST-GATES.md` and the `host/Makefile`.

ESP-IDF builds use ESP-IDF v5.4.4 with target `esp32s3`:

```sh
cd test_apps/m4_power_bench
idf.py set-target esp32s3
idf.py build
```

A change must build from a fresh clone with no files, weights or libraries
from another project.

## Rules

- Keep all tracked text ASCII. The CI gate rejects non-ASCII bytes and em
  dashes in tracked text files.
- Keep relative documentation links valid. `tools/check_doc_links.py` fails on
  a link whose target is not tracked.
- Every numeric claim in the docs must be reproducible from a named gate.
- Do not commit key material, records, fixtures or private material. DS tests
  generate fresh key material on every run.
- Label synthetic evidence as synthetic. Never describe a host result as a
  hardware result.
- Add a gate with a named PASS line for every new security claim.

## Hardware and irreversible operations

No automatic process in this repository may:

- burn an eFuse
- enrol Secure Boot
- activate flash encryption
- erase or replace a board's bootloader or partition table

Hardware qualification is maintainer-controlled. It needs a named operator, an
independent witness, a recorded starting state and a restore check. Preparation
packs are not authorisations to execute.

## Commits

- Keep one logical change per commit.
- Explain the security property that changes, not only the files touched.
- Update the capability matrix and the relevant qualification record in the
  same commit as the code.
- Do not rewrite published history without an explicit maintainer decision.

## Licence

Contributions are accepted under GPL-3.0-only, matching `LICENSE`. Retain SPDX
headers in new files.
