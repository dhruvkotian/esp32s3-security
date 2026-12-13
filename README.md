# esp32s3-security

ESP32-S3 device security framework for cryptographic identity, secure
provisioning, hardware-backed trust, protected model access, OTA security and
device lifecycle management.

The repository supplies host-testable security components, ESP-IDF components
and qualification tooling. The provider ABI is the interface an application
consumer links against. It is a general consumer contract, not a dependency on
a particular application tree: the standalone host gates, provider ABI checks
and ESP-IDF builds in this repository do not require an external checkout.

## Status

Host validation, provider ABI tests and the standalone ESP-IDF builds are
implemented and green. A fail-closed integration image has booted on a lab
ESP32-S3 and is recorded in `docs/HARDWARE-EVIDENCE.md`. That run proves the
provider and model-key paths fail closed with no backend installed.

Hardware qualification that needs irreversible state remains blocked. No eFuse
burn, Secure Boot enrolment, flash-encryption activation, production root
ceremony or provisioned-key operation is claimed. Synthetic fixtures are
labelled synthetic and are never presented as hardware results.

Capability status is tracked in `docs/CAPABILITY-MATRIX.md`. The four levels
are kept separate:

| Level | Meaning |
| --- | --- |
| Host tested | The logic runs on the host with test backends and fixtures |
| ESP-IDF build tested | The component or application builds for `esp32s3` |
| ESP32-S3 integration tested | A non-destructive image boots on a lab board |
| Hardware qualified | Provisioned keys and irreversible operations are exercised |

The fail-closed board boot belongs to the third level. It is not
provisioned-provider qualification.

## What it provides

- Device identity export and challenge verification
- Provisioning records, provisioning state and recovery
- `D_UNWRAP` key wrapping and the unwrap device port
- Security generation, `SECURE_VERSION` and OTA selection
- Release authorisation and trust state
- eFuse preflight, first-boot side effects and decommission
- Protected model access through a provider ABI with a one-tile key lifetime
- Qualification records, run packs and evidence classification

The H1 to H7 work packages describe the hardware security programme. They are
qualification material, not a claim that the hardware stage has passed.

## Architecture

`docs/ARCHITECTURE.md` describes the trust boundaries, the component map and
the consumer integration model. In summary:

- The security components own identity, provisioning, generation, state, OTA
  observation, preflight and lifecycle.
- The provider ABI owns the boundary between the security library and an
  application that needs an authenticated model key.
- The application consumer supplies the platform backend and calls
  `esp32s3_sec_model_key()` for one authenticated tile at a time.
- A combined consumer image is an optional integration test. The standalone
  security build and host gates do not compile or clone the consumer.

## Provider ABI

`include/esp32s3_security_provider.h` is the canonical provider interface.
The pinned digest is in `include/esp32s3_security_provider.sha256`. The
implementation lives in `src/provider/`, and the contract is documented in
`docs/PROVIDER-CONTRACT.md`.

The real provider and the stub provider are mutually exclusive. The selector
guard rejects a build that enables both, and the duplicate-symbol link test
proves two implementations cannot coexist. The stub fails closed and is
test-only.

`esp32s3_sec_model_key()` returns caller-owned plaintext for one authenticated
tile operation only. The contract requires immediate caller-side zeroisation,
no caching, no logging and no provider-retained pointer. The maximum key
length is `ESP32S3_SEC_MODEL_KEY_MAX`, and a shorter output buffer is rejected
before any plaintext is written.

The host gate proves both provider requirements explicitly:
`make check-provider-exclusion` runs the compile-option check and the negative
duplicate-symbol link test, and `make check-provider-model-key` runs the
maximum-length, short-buffer, zeroisation, no-cache, no-pointer-retention and
one-tile consumer tests. Each claim has a named PASS line in the CI log.

## Layout

- `components/` security components: provisioning, generation, preflight,
  unwrap port, state port, OTA port and the qualification-only D_SIGN adapter
- `examples/` ESP-IDF examples for the preflight and generation components
- `include/` the provider interface and its pinned digest
- `src/provider/` the provider implementation and selector guard
- `test_apps/` ESP-IDF test applications and qualification apps
- `host/` host gates and probes
- `tests/` standalone host tests
- `tools/` host tooling, including fresh DS key generation
- `docs/` architecture, design, plan, status, run pack and qualification documents
- `logs/` evidence records, with synthetic fixtures labelled as such

## Build and test

Host requirements are a C compiler, Python 3, the Python `cryptography`
package and OpenSSL development headers.

Run the host suite from `host/`:

```sh
make check-provider-abi
make check-provider-exclusion
make check-provider-model-key
make check-sha256-vendor
make check-legacy-ds
make check-m4-provisioning
make check-m4-generation
make check-m4-unwrap
make check-m4-dsign
make check-m4-ds-params
make check-m4-ds-record
make check-m4-ds-e2e
make check-m4-gate3-readiness
make check-security-gate2
make check-doc-links
```

The complete gate list, including build-only targets, is in
`docs/M4-I3-HOST-GATES.md`. `docs/CAPABILITY-MATRIX.md` maps each capability to
the level it has reached.

The test applications build with ESP-IDF v5.4.4 for `esp32s3`:

```sh
cd test_apps/m4_power_bench
idf.py set-target esp32s3
idf.py build
```

Components are consumed from `components/` through `EXTRA_COMPONENT_DIRS` in
each application's `CMakeLists.txt`. A fresh clone builds and passes the host
suite without files, weights or libraries from another project.

## Documentation

- `docs/README.md` is the documentation index
- `docs/ARCHITECTURE.md` covers trust boundaries and the consumer model
- `docs/CAPABILITY-MATRIX.md` records host, build, integration and
  qualification status
- `docs/PROVIDER-CONTRACT.md` defines the provider ABI and key lifetime
- `docs/M4-PROVISIONING.md` is the production provisioning and trust design
- `docs/M4-I3-DEVICE-PACKAGES.md` defines the device-package interfaces
- `docs/M4-I3-DSIGN-SEQUENCE.md` covers device-generated `D_SIGN`
- `docs/M4-I3-HARDWARE-QUALIFICATION.md` defines the hardware gates
- `docs/M4-I3-HOST-GATES.md` lists the host gates
- `docs/HARDWARE-EVIDENCE.md` records the fail-closed board boot
- `docs/SHA256-VENDOR.md` records the vendored SHA-256 provenance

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

## Contributing and reporting

See `CONTRIBUTING.md` for the build, test and documentation rules. Report
security vulnerabilities privately as described in `SECURITY.md`. Do not open a
public issue for a suspected vulnerability.

## Licence

New first-party code in this repository is GPL-3.0-only. The full text is in
`LICENSE`. Third-party notices and technical provenance are in
`THIRD_PARTY_NOTICES.md` and the `third_party/` records. Release history is in
`CHANGELOG.md`.
