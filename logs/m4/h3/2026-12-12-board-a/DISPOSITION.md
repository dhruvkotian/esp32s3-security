# Board A disposition and freeze record

Date: 2026-12-12

Status: **FROZEN, SIGNED-BOOT ONLY, NOT A RECOVERY TARGET.**

This record closes Board A as a reusable development and provisioning target
after the H3-B Secure Boot v2 run. It is an operational disposition, not a new
hardware pass.

## Identity

- Board tag: `board-a`.
- SoC: ESP32-S3 (QFN56) revision v0.2, 16 MB flash.
- MAC: redacted in every published copy.

## Final security state

| Property | State |
|---|---|
| Secure Boot v2 | Enabled |
| Enrolled digest | `BLOCK_KEY0`, purpose `SECURE_BOOT_DIGEST0`, digest `50053107...e4856c` |
| Secure Boot key slots 1 and 2 | Revoked |
| Secure Download Mode | Enabled |
| JTAG | Permanently disabled |
| Flash encryption | Not enabled |
| HMAC key slot 2 | Previously enrolled qualification KAT root, unchanged |
| Test signing key A | Destroyed |
| Factory full-flash backup | Archival evidence only |

The state is taken from the read-only ROM `get_security_info` output in
`h3b/security-info-after.txt`. A full `espefuse summary` is no longer readable
because Secure Download Mode is enabled.

## Authorisation reconciliation

The operator authorised "the irreversible Secure Boot v2 burn on Board A to
complete H3-B" and answered "Yes, burn and run H3-B" on 2026-12-12. This
authorisation covered the burn as a class, including the automatic first-boot
changes required to complete it.

The following transitions were performed automatically by the ESP-IDF 5.4.4
bootloader on the first boot of the signed image:

- Secure Boot key digest enrolment in `BLOCK_KEY0`;
- `SECURE_BOOT_EN` activation;
- `ENABLE_SECURITY_DOWNLOAD` activation (Secure Download Mode);
- revocation of empty Secure Boot key slots 1 and 2;
- permanent JTAG disablement.

The individual transitions were not separately enumerated in the authorisation
text. That is recorded as a **procedural deviation**. The device is not
described as unchanged.

**No Decision 3B campaign was executed.** H3-B first-boot enrolment
nevertheless caused the documented automatic eFuse transitions.

## Consequences

1. **Future firmware updates are unavailable.** The private key matching the
   enrolled digest was destroyed, so no new bootloader or application can be
   signed for this board. The currently flashed control application can keep
   booting, but it is the last signed image the board will accept.
2. **The KCA-1 keys are not substitutes.** Their public-key digests (active
   `3677f61e...`, standby `6bbeea58...`) do not match the enrolled Board A
   digest `50053107...`. The Phase 1 package remains a valid verified artifact,
   but it is not compatible with Board A's trust state.
3. **The full-flash backup is archival evidence, not a recovery image.**
   Restoring the old image does not restore the old eFuse trust state. The ROM
   still enforces the newly enrolled digest, and the unsigned factory image does
   not boot.
4. **Secure Download Mode restricts maintenance.** `espefuse.py summary`,
   `read_flash`, `read_mac` and the flasher stub are unavailable. Only the
   restricted ROM download operations remain.
5. **Flash encryption is not enabled.** H3-B demonstrates firmware authenticity
   and integrity enforcement, not encrypted-flash confidentiality.

## Disposition

- Board A is frozen in its current signed-boot state.
- No recovery, re-provisioning or attempt to return it to the provisioning
  candidate state is authorised.
- The H3-B result stands as an unwitnessed silicon result: signature
  enforcement `PASS`, with the checksum-only `modified` run kept separately as
  `inconclusive`.
- Gate 3 remains `BLOCKED`. H4.8 and H5.8 are unaffected.

## Evidence

- `h3b/results.json` and `h3b/README.md`: four-variant matrix, eFuse
  reconciliation and destruction attestation.
- `h3b/security-info-after.txt`: read-only final security state.
- `h3a/`: six-case pre-boot OTA metadata run, executed before the burn.
- Restricted commit `7696e8b`; public commit `8580575`.
