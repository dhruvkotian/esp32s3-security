# Release notes: 0.1.0

Published: v0.1.0
Release commit: 0fb2b39f43b8f011f247404a4e14fc56dff0969d
Release type: Initial public release
Status: Published on GitHub.

This file describes what the first release contains and what it explicitly
does not claim.

## What this release is

A standalone ESP32-S3 device security framework for cryptographic identity,
provisioning, hardware-backed trust, protected model access, OTA security and
device lifecycle management.

It ships:

- the provider ABI header and its pinned digest
- real and stub provider implementations with mutual exclusion
- security components for preflight, generation, provisioning, OTA observation,
  state port, unwrap port and the qualification-only `D_SIGN` adapter
- host gates for the provider contract and the security capabilities
- ESP-IDF test applications for target `esp32s3`
- qualification records for the H1 to H7 programme

## Supported build

| Item | Value |
| --- | --- |
| Target | `esp32s3` |
| ESP-IDF | v5.4.4 |
| Host OS used by CI | Ubuntu 24.04 |
| Host compiler | `cc` |
| Host dependencies | Python 3, Python `cryptography`, OpenSSL development headers |
| Licence | GPL-3.0-only |

## Evidence summary

| Level | Result |
| --- | --- |
| Host gates | PASS for the documented suite |
| ESP-IDF build | PASS for the shipped test applications |
| ESP32-S3 integration | PASS for the non-destructive fail-closed boot |
| Hardware qualification | BLOCKED and not claimed |

The fail-closed integration boot is recorded in `docs/HARDWARE-EVIDENCE.md`.
It proves that the provider and `model_key` fail closed with no backend
installed. It does not prove a provisioned provider success path, a key unwrap,
model loading, OTA or any irreversible operation.

`docs/CAPABILITY-MATRIX.md` is the authoritative mapping from capability to
evidence level.

## Explicit limitations

- No eFuse burn, Secure Boot enrolment or flash-encryption activation is
  performed, automated or claimed.
- Gate 3 provisioning is blocked on a disposable board, test keys and a
  witnessed ceremony.
- Gate 4A model loading, Gate 4B OTA and rollback, and Gate 4C decommission are
  blocked on a provisioned sacrificial board.
- H3-A and H3-B data is complete but unwitnessed. It is not a witnessed
  qualification.
- H1 hardware results used a public KAT root and are not production-root
  qualification.
- The production factory tool is not started.
- Runtime confidentiality after firmware compromise, physical probing,
  decapsulation, unrestricted fault injection and per-device confidentiality
  under a shared-DEK model are out of scope.
- A green CI run proves the documented host and build checks only. It is not a
  production qualification.

## Upgrade and compatibility

- The provider ABI version is 1.
- A structure layout, enum value, function signature or status-code meaning
  change is an ABI change and needs a version increment.
- Model package format revision 2 is the frozen interface. This release adds no
  package revision.

## Reproducing the checks

From `host/`, run the suite in `docs/M4-I3-HOST-GATES.md` and the `Makefile`.
From a test application directory, run:

```sh
idf.py set-target esp32s3
idf.py build
```

A fresh clone builds and passes the host suite without files, weights or
libraries from another project.
