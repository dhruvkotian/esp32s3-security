# Changelog

All notable changes are recorded here. This project has no published release
yet; the first release candidate is 0.1.0.

## 0.1.0 (unreleased)

First standalone release candidate for the ESP32-S3 device security framework.

### Added

- Device identity export and challenge verification
- Provisioning records, provisioning state and recovery
- `D_UNWRAP` key wrapping and the unwrap device port
- Security generation, `SECURE_VERSION` and OTA selection
- Release authorisation and trust state
- eFuse preflight, first-boot side effects and decommission planning
- Provider ABI with real and stub implementations, a compile selector and a
  duplicate-symbol exclusion test
- Protected model key path with a one-tile lifetime and caller zeroisation
- Host gate suite covering provider ABI, vendor SHA-256, DS parameters, DS
  records, device identity, provisioning, generation, OTA, preflight and
  lifecycle
- Capability matrix separating host, ESP-IDF build, ESP32-S3 integration and
  hardware qualification
- Sanitised fail-closed ESP32-S3 integration evidence
- H1 to H7 qualification records and preparation packs

### Known limitations

- No eFuse burn, Secure Boot enrolment or flash-encryption activation is
  claimed or automated.
- Gate 3 provisioning and Gate 4 lifecycle work are blocked on hardware and an
  independent witness.
- H3-A and H3-B data is complete but unwitnessed.
- The fail-closed board boot does not exercise a provisioned provider, key
  unwrap, model loading or OTA.
- The stub provider is test-only and fails closed.
- Runtime confidentiality after firmware compromise is out of scope.
- Physical bus probing, decapsulation and unrestricted fault injection are out
  of scope.
- Per-device confidentiality under the shared-DEK model is out of scope.

### Security

- No fixed DS key, record or fixture is committed. DS key material is
  generated fresh on every run.
- `tests/no_legacy_ds_material.sh` fails on legacy fixed DS material by name
  and digest.
