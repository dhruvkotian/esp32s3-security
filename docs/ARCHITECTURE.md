# Architecture

This document describes the standalone security system: its trust boundaries,
components, key hierarchy and how an application consumes the provider ABI. It
does not repeat the full provisioning design. That is in
`M4-PROVISIONING.md`.

## Consumer model

The security library is the producer of the provider ABI. An application
consumer is any firmware that:

- links one provider implementation, real or stub,
- installs a platform backend for the real provider,
- calls `esp32s3_sec_model_key()` before one authenticated tile operation,
- uses the key for that operation only and zeroises it immediately.

The consumer is not part of this repository. Integration is optional: the host
gates, provider ABI tests and ESP-IDF builds here run without a consumer
checkout. A combined consumer image is an integration test, not a prerequisite.

## Components

| Component | Responsibility |
| --- | --- |
| `components/m4_preflight` | Read-only eFuse and partition preflight |
| `components/m4_generation` | Security generation, `SECURE_VERSION` and OTA selection |
| `components/m4_provisioning` | Provisioning records, state and recovery |
| `components/m4_ota_port` | Read-only OTA observation |
| `components/m4_dsign_qual` | Qualification-only `D_SIGN` adapter |
| `src/provider` | Provider ABI implementation, selector guard and stub |
| `host/` | Host gates, probes and fixture checks |
| `test_apps/` | ESP-IDF applications and qualification images |

## Trust boundaries

| Boundary | Input | Enforcement |
| --- | --- | --- |
| Factory station to device | Provisioning record, key records, eFuse writes | Dual-control ceremony, logged burns, preflight |
| Publisher to device | Signed release, package, envelope | `P_REL`, `P_ROOT`, generation floor |
| Device to verifier | `D_SIGN` measurement report or challenge | DS signature, fresh nonce, pinned `D_ID` |
| Application to security library | Provider calls and backend table | ABI version, selector guard, one-tile key lifetime |
| Host tooling to device | Test fixtures and records | Host-only gates, no serial or eFuse access |

## Key hierarchy

| Key | Location | Purpose | Protection |
| --- | --- | --- | --- |
| `D_ROOT` | eFuse `KEY2` | Derives `K_wrap`, `K_floor` and `K_state` | Read and write protected |
| `K_wrap` | Derived, never stored | Protects the `D_UNWRAP` blob at rest | HMAC under `D_ROOT` |
| `K_floor` | Derived, never stored | Authenticates the version-floor record | HMAC under `D_ROOT` |
| `K_state` | Derived, never stored | Authenticates the provisioning state | HMAC under `D_ROOT` |
| `D_UNWRAP` | RSA-3072 private key, AES-GCM blob in flash | Unwraps the package DEK | `K_wrap`, decrypted into RAM and zeroised |
| `D_SIGN` | DS RSA-3072 parameters, HMAC key in eFuse `KEY3` | Signs reports and challenges | DS peripheral |
| `D_ID` | Public key of `D_SIGN` | Device identity | Public |
| `P_ROOT` | Offline | Certifies `P_REL` | Offline root |
| `P_REL` | Offline | Signs packages and releases | Release key |
| `P_SB_ACTIVE`, `P_SB_STANDBY` | Offline | Sign firmware images | Secure Boot digest slots |

The derived-key labels are domain separated:
`HMAC-SHA256(D_ROOT, "m4/unwrap-key/v1")`,
`HMAC-SHA256(D_ROOT, "m4/version-floor/v1")` and
`HMAC-SHA256(D_ROOT, "m4/provisioning-state/v1")`.

## Records and interfaces

- The provisioning record binds `D_ID`, the `D_UNWRAP` public key, the device
  generation and the station authorisation.
- The factory manifest is signed by `P_MFG`, not by the release key.
- The release record is signed by `P_REL` and is accepted only at the enforced
  generation.
- The provisioning state record uses five authenticated states: `blank`,
  `keys_ready`, `provisioned`, `production_pending` and
  `production_active`.
- The OTA package and the model package are separate interfaces. Device
  packages are defined in `M4-I3-DEVICE-PACKAGES.md`.

## Evidence levels

The project keeps four levels separate:

| Level | What it proves |
| --- | --- |
| Host | Logic and validation run with test backends and fixtures |
| ESP-IDF build | The code compiles and links for `esp32s3` |
| Board integration | A non-destructive image boots and runs a named check |
| Hardware qualification | Provisioned keys and irreversible state are exercised |

`CAPABILITY-MATRIX.md` maps each capability to its level. A host result never
counts as a hardware result, and a fail-closed board boot never counts as a
provisioned-provider success.

## Non-goals

- Runtime confidentiality after firmware compromise
- Physical bus probing, decapsulation or unrestricted fault injection
- Per-device confidentiality under a shared-DEK model
- A production root ceremony in this repository
- Automatic eFuse programming, Secure Boot enrolment or flash encryption
