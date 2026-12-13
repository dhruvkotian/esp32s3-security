# Documentation index

This index groups the documents by purpose. Every document describes the
standalone security project; consumer integration is described through the
provider interface.

## Architecture

- `ARCHITECTURE.md`: trust boundaries, component map, key hierarchy and the
  application consumer model
- `PROVIDER-CONTRACT.md`: provider ABI, ownership and model-key lifetime
- `SECURITY-THREAT-MODEL-NOTES.md`: threat-model boundary used by the security
  components

## Provisioning and identity

- `M4-PROVISIONING.md`: production provisioning, device trust and measurement
  design (revision 2)
- `M4-I3-DEVICE-PACKAGES.md`: device-package interfaces, encoding and limits
- `M4-I3-DSIGN-SEQUENCE.md`: device-generated `D_SIGN` sequence
- `M4-I3-EFUSE-CHANGE-MATRIX.md`: eFuse field changes and their evidence
- `M4-I3-FAILURE-POLICY.md`: failure outcomes and recovery rules

## Keys and cryptographic operations

- `PROVIDER-CONTRACT.md`: model-key boundary and lifetime
- `M4-I3-EFUSE-CHANGE-MATRIX.md`: key purposes and read/write protection
- `SHA256-VENDOR.md`: vendored SHA-256 provenance and vectors
- `M4-I3-DSIGN-SEQUENCE.md`: signing-key creation and adoption

## OTA security

- `M4-I3-OTA-COMPATIBILITY.md`: release and rollback compatibility
- `M4-I3-DEVICE-PACKAGES.md`: OTA package interface
- `M4-I3-REPLICA-IMAGE.md`: exact-generation replica rule
- `M4-I3-H3A-RUN-PACK.md`, `M4-I3-H3B-RUN-PACK.md`: preparation-only OTA
  metadata and Secure Boot matrix packs

## Testing and qualification

- `CAPABILITY-MATRIX.md`: host, build, integration and qualification status
- `M4-I3-HOST-GATES.md`: host gate catalogue
- `M4-I3-EVALUATION.md`: evaluation plan and claim boundaries
- `M4-I3-HARDWARE-QUALIFICATION.md`: hardware gates and verdict vocabulary
- `M4-I3-GATE3-READINESS.md`: Gate 3 readiness decision
- `M4-I3-PLAN.md`: programme plan and current status
- `M4-I3-REMAINING-WORK.md`, `M4-I3-STATUS-COMPACTION.md`: open work and status

## Hardware evidence

- `HARDWARE-EVIDENCE.md`: fail-closed ESP32-S3 integration boot
- `../logs/integration/fail-closed-2026-12-13/`: sanitised boot and eFuse scope

## Lifecycle

- `M4-I3-REMAINING-WORK.md`: H7.1 to H7.11 lifecycle work and the board switch
- `M4-I3-H4-H5-SOFTWARE-PLAN.md`: host software plan for the lifecycle work
- `M4-I3-H6-PROTECTION-MODEL.md`: protection-closure model
- `M4-I3-STATUS-COMPACTION.md`: Board A disposition and recovery limits

## Project operation

- `../CONTRIBUTING.md`: build, test and documentation rules
- `../SECURITY.md`: vulnerability reporting
- `../CHANGELOG.md`: release history
- `RELEASE-NOTES-v0.1.0.md`: prepared first-release notes and limitations
