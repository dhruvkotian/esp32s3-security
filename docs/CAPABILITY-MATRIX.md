# Capability and evidence matrix

This matrix separates four levels of evidence. A result at one level is never
promoted to the next.

| Level | Meaning |
| --- | --- |
| Host tested | Logic and validation run on the host with test backends and fixtures |
| ESP-IDF build tested | The component or application compiles and links for `esp32s3` with ESP-IDF v5.4.4 |
| ESP32-S3 integration tested | A non-destructive image boots on a lab board and runs a named check |
| Hardware qualified | Provisioned keys and irreversible operations are exercised under a witnessed procedure |

The host suite is `make check-*` from `host/`. It is the same suite that runs in
CI. Synthetic fixtures are labelled synthetic and are never counted as hardware
results.

## 1. Security capabilities

| Capability | Host tested | ESP-IDF build tested | ESP32-S3 integration tested | Hardware qualified | Evidence |
| --- | --- | --- | --- | --- | --- |
| Device root derivation (`K_wrap`, `K_floor`, `K_state`) | PASS | PASS | Not exercised | No | `host/m4_hq21_probe.c`, `check_m4_provisioning.sh` |
| Device identity export and challenge verification | PASS | PASS | Not exercised | No | `tools/m4_identity.py`, `test_apps/m4_dsign_device` |
| Provisioning records, state and recovery | PASS | PASS | Not exercised | No | `check_m4_provisioning.sh`, `test_apps/m4_state_port` |
| `D_UNWRAP` seal and unseal | PASS | PASS | Not exercised | No | `check_m4_unwrap.sh`, `test_apps/m4_unwrap_port` |
| Security generation and `SECURE_VERSION` | PASS | PASS | Not exercised | No | `check_m4_generation.sh`, `test_apps/m4_state_port` |
| OTA selection observation | PASS | PASS | Not exercised | No | `check_m4_ota.sh`, `test_apps/m4_ota_port` |
| Release authorisation and trust state | PASS | Read-only component | Not exercised | No | `tools/m4_release_auth.py`, `check_m4_release_auth.sh` |
| eFuse preflight | PASS | PASS | Read-only fields observed | No | `check_m4_preflight.sh`, `test_apps/m4_hmac_probe` |
| Decommission planner | PASS | PASS | Not exercised | No | `check_m4_decommission.sh` |
| Provider ABI, real and stub | PASS | PASS | Fail-closed path PASS | No | `check_provider_abi.sh`, `tests/provider_*` |
| Protected model key path | PASS | PASS | Fail-closed path PASS | No | `check_provider_abi.sh model-key`, `HARDWARE-EVIDENCE.md` |
| HQ-2.4 package authentication ordering | Not run here | Consumer supplied | Not run here | No | Optional consumer integration test |
| `D_SIGN` device key operation | Model PASS | PASS | Not permitted | Blocked | `check_m4_dsign.sh`, `test_apps/m4_dsign_device` |
| H4 root-profile enforcement | PASS | Not applicable | Not exercised | No | `check_m4_target_baseline.sh` |
| H5 end-to-end identity (software) | PASS | Not applicable | Not exercised | No | `check_m4_ds_e2e.sh` |
| H6 protection-closure model | PASS (Class A) | Not applicable | Not exercised | No | `check_m4_h6_protection.sh` |
| H7 lifecycle model | PASS | PASS | Not exercised | No | `check_m4_h7_lifecycle.sh` |

`PASS` at host level means the named gate prints a PASS line for every claim.
It does not prove the HMAC peripheral, the DS peripheral, a burned key or any
model-loading behaviour.

## 2. Hardware programme status

| Area | Status | Note |
| --- | --- | --- |
| Fail-closed integration boot | ESP32-S3 integration tested, PASS | Non-destructive, no key operation, board restored |
| H1 entropy and HMAC | Exercised, not production qualified | Board A `KEY2` was the public KAT root, not `ROOT_PROD` |
| H2 NVS persistence | Closed with a named limitation | Power-cut attribution limitation recorded |
| H3-A pre-boot OTA observation | Data complete, unwitnessed | Six cases ran; the missing item is an independent witness |
| H3-B Secure Boot v2 enforcement | Data complete, unwitnessed | Signature enforcement passed; a burn happened automatically and the deviation is recorded |
| Gate 3 provisioning | BLOCKED | Needs a disposable board, a witnessed ceremony and test keys |
| Gate 4A model loading | BLOCKED | Needs a provisioned sacrificial board |
| Gate 4B OTA and rollback | BLOCKED | Needs a provisioned sacrificial board |
| Gate 4C decommission | BLOCKED | Terminal burn, needs a provisioned board |
| Production factory tool | Not started | Waits on the hardware procedure |

Board A is a closed archive target. It is permanently signed-boot only after
the H3-B run and cannot accept new firmware. Gate 3 and Gate 4 need a different
board. The detailed records are in `M4-I3-HARDWARE-QUALIFICATION.md`,
`M4-I3-REMAINING-WORK.md` and `M4-I3-STATUS-COMPACTION.md`.

## 3. Claim boundaries

- A host gate is not hardware qualification.
- A fail-closed board boot is not a provisioned-provider success.
- H1 hardware results on a public KAT root are not production-root
  qualification.
- H3-A and H3-B data without an independent witness is not a witnessed
  qualification.
- A green CI run proves the documented host and build checks, not production
  readiness.

No eFuse burn, Secure Boot enrolment or flash-encryption activation is
performed automatically by this repository.
