# M4-I3 status, Board A postmortem and recovery assessment

Date: 2026-12-12. Host-only update: 2026-12-13.

Status: **H1 AND H2 CLOSED; H3-A AND H3-B DATA COMPLETE BUT UNWITNESSED;
BOARD A FROZEN; GATE 3 AND GATE 4 BLOCKED.**

This is a single-read compaction of what is done, what happened to Board A,
whether it can be recovered, and what experiments remain. The detailed phase
plan stays in [`M4-I3-REMAINING-WORK.md`](M4-I3-REMAINING-WORK.md). This note
does not authorise a burn, flash, OTA or production ceremony.

The 2026-12-13 update is host-only: the full encrypted DS record (H5.3) is
complete and gated. No board state, eFuse, key or hardware claim changed.

## 1. Bottom line

- H1 entropy and HMAC, H2 NVS persistence, H3-A pre-boot OTA observation and
  H3-B Secure Boot v2 enforcement have all been exercised.
- H1, H2 and H3 are not production qualifications. H2 is closed with a named
  limitation. H3-A and H3-B are data complete but have no independent witness.
- Board A was used for the destructive H3-B run and is now permanently
  signed-boot only. The test signing key was destroyed, Secure Download Mode is
  on, and JTAG is disabled.
- **Board A cannot be returned to its pre-H3-B state and cannot accept new
  firmware.** The currently flashed signed control image is the last image it
  will boot.
- H4, H5, H6 and H7 hardware work needs new boards. Host-side H4/H5/H6/H7 work
  can continue now without hardware.

## 2. What is done

| Area | Result | Notes |
|---|---|---|
| H1 entropy | `PASS` | Entropy health sampling on Board A |
| H1 HMAC | `PASS` against the public KAT root | `KEY2` purpose `HMAC_UP`; `K_state` and domain separation match the KAT |
| H1 root identity | Finding recorded | Board A `KEY2` is the public KAT root, not `d_root.bin`; H1 is not H4 production-root qualification |
| H2 NVS persistence | Closed with limitation | `H2_HARDWARE_PASS_WITH_POWER_CUT_ATTRIBUTION_LIMITATION`; port frozen, not repeated without a new failure |
| H3-A pre-boot OTA | Six cases executed | Erased `rewritten`; valid `match`; lone `PENDING_VERIFY` `rewritten` to `ABORTED`; invalid CRC `match`; both populated `match`; conflicting `match` |
| H3-A pack | 52 pass, 0 fail, 1 incomplete | Incomplete item is the absent independent witness |
| H3-B Secure Boot v2 | Four-variant matrix | Control accepted; checksum-fixed modified rejected at signature; key B rejected; invalid signature block rejected |
| H3-B pack | 46 pass, 0 fail, 1 incomplete | Incomplete item is the absent independent witness |
| H4 software | H4.1 to H4.7 `PASS` | `K_wrap` KAT, full-record AES-256-GCM KAT, tamper, truncation, zeroisation |
| H5 software | H5.1 to H5.7 `PASS` | RSA-3072 conversion, Montgomery KAT, full 1604-byte encrypted DS record, encoding, verification, zeroisation, no software fallback |
| Target baseline | Tool, schema and Board A example | `m4-target-security-baseline/v1`; root profiles guarded; Board A baseline committed |
| Secure Boot / FE design | Host protection model and structural checks | No H6 hardware result; the Board A capture is the negative fixture |

The two H3 packs are public at
`logs/m4/h3/2026-12-12-board-a/h3a/` and
`logs/m4/h3/2026-12-12-board-a/h3b/`. Board A's frozen-state baseline is at
`logs/m4/target-baseline/2026-12-12-board-a/`.

## 3. What we did to Board A

1. Captured a full-flash backup and verified it twice; the restore hash is
   `7ab98a64...f1a508`.
2. Captured the read-only eFuse summary before any burn.
3. Flashed the dedicated OTA test layout and ran the six H3-A cases, reading
   the otadata sectors before each boot. Restored the verified image and
   confirmed the read-back hash.
4. Built the application with the secure profile and flashed it for H3-B.
5. On the first boot the ESP-IDF 5.4.4 bootloader burned the Secure Boot v2
   state automatically. The signed control booted.
6. Ran the four-variant matrix: control, checksum-fixed modified, wrong key,
   invalid signature block. Restored the signed control afterwards.
7. Captured `get_security_info`, then overwrote and unlinked both ephemeral
   private keys. No copy remains in the repository, its history, the build
   directory or `/tmp`.
8. Froze the board and recorded its disposition in
   `logs/m4/h3/2026-12-12-board-a/DISPOSITION.md`.

## 4. The mistake

There were three separate issues. Only the first two concern the board.

### 4.1 The burn happened automatically, before the planned sequence

The secure build enables `CONFIG_SECURE_BOOT` and
`CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE`. On the first boot of the signed
image, the bootloader burned:

- the key digest into `BLOCK_KEY0` as `SECURE_BOOT_DIGEST0`;
- `SECURE_BOOT_EN`;
- `ENABLE_SECURITY_DOWNLOAD` (Secure Download Mode);
- revocation of the empty key slots 1 and 2;
- permanent JTAG disablement.

The plan was an explicit `espefuse burn_key_digest`, a control boot with
enforcement still off, then enable. The automatic profile collapsed that
sequence into one first boot, so there is no enforcement-off control boot.

The operator authorised "the irreversible Secure Boot v2 burn on Board A to
complete H3-B". That covered the burn as a class, but the individual automatic
transitions, especially Secure Download Mode, were not separately enumerated.
This is recorded as a **procedural deviation**. The device is not described as
unchanged. No Decision 3B campaign was executed.

### 4.2 The irreversible run consumed the only board

The H3-B run pack defaults to a separate sacrificial board. Board A was used
instead after explicit authorisation, with no spare available. That was a
recorded deviation, not an unauthorised action. The consequence is that there
is now no reflashable qualification target, and the remaining H4/H5/H6/H7
hardware work cannot start until a new board arrives.

### 4.3 The first modified image was rejected at the checksum

The prepared `modified.bin` flipped a payload byte without recomputing the ESP
image checksum and simple hash, so the bootloader rejected it at
`Checksum failed` before the signature check. It was recorded as
`inconclusive`, not as a signature result. A corrected
`modified-checksum-fixed.bin` recomputed the integrity fields and left the
signature block untouched; it was then rejected with `image valid, signature
bad`. This was a test-artifact mistake, not a board mistake.

## 5. Board A final state

| Property | State |
|---|---|
| Secure Boot v2 | Enabled |
| Enrolled digest | `BLOCK_KEY0`, `SECURE_BOOT_DIGEST0`, `50053107...e4856c` |
| Secure Boot key slots 1 and 2 | Revoked |
| Secure Download Mode | Enabled |
| JTAG | Permanently disabled |
| Flash encryption | Not enabled, `SPI_BOOT_CRYPT_CNT` `0x0` |
| `KEY2` | Public qualification KAT root, `HMAC_UP`, read and write protected |
| `KEY3` | Blank |
| Test signing key A | Destroyed |
| Current image | Signed control, boots with `SECURE-BOOT enabled`, `RESULT pass=5 fail=0` |
| Factory full-flash backup | Archival evidence only |

## 6. Recovery assessment

### 6.1 What "recovery" could mean

There are four different questions. They have different answers.

| Goal | Possible? | Reason |
|---|---|---|
| Return to the pre-H3-B trust state | **No** | eFuse is one-way; `SECURE_BOOT_EN` and the enrolled digest cannot be cleared |
| Boot a different signed image | **No** | Key A is destroyed and no copy exists; only key A matches the enrolled digest |
| Keep the current signed image booting | **Yes, with care** | The image and bootloader are intact; resets are safe |
| Recover after the current image is erased or corrupted | **No** | There is no key to sign a replacement and no readable backup path that restores the trust state |

### 6.2 Why the old state cannot be restored

- Secure Boot v2 enrolment is permanent. The ROM checks the application
  against the digest in `BLOCK_KEY0` on every boot.
- Key A's private half was overwritten with random bytes, synced and unlinked.
  The repository, git history, build directories and `/tmp` were checked; no
  copy remains.
- The factory backup restores flash contents only. It does not restore eFuse.
  Booting the old unsigned factory image would fail the Secure Boot check.
- Secure Download Mode blocks `espefuse.py summary`, `read_flash`, `read_mac`
  and the flasher stub. JTAG is permanently disabled. There is no supported
  path to change the eFuse state.
- Flash encryption being disabled does not help. It is a confidentiality
  feature; it has no bearing on the authenticity lock.

### 6.3 Why the board is not "bricked" yet

Board A still boots the signed control image. It is a working, locked appliance,
not a dead board. The risk is that it has exactly one bootable image. If that
application partition is erased, corrupted or overwritten, no replacement can
be signed, and the board becomes unbootable.

Preservation rules:

- Do not write the bootloader, partition table or either app slot.
- Do not move otadata to a slot that has no bootable image.
- Do not attempt eFuse changes; they are blocked and would be irreversible.
- Keep the verified backup as archive evidence, not as a recovery image.

A hardware fault, ROM exploit or glitch recovery is not a supported path. It is
out of scope, would not restore the old trust state, and would not be accepted
as qualification evidence.

### 6.4 What would have prevented this

- A spare sacrificial board, so the destructive run did not consume the only
  target.
- An explicit burn with `CONFIG_SECURE_BOOT` left off for the control boot, so
  enforcement-off behaviour could be observed first.
- Keeping key A would have allowed future signed images, but it would have
  defeated the ephemeral-key isolation that H3-B was designed to demonstrate.
  The correct security choice and the loss of update capability are the same
  decision.

## 7. Experiments left

### 7.1 Host-only, can start now

| Item | Work |
|---|---|
| H7 lifecycle models | Firmware and model downgrade, interrupted OTA, corrupted or missing state, terminal-state enforcement |
| H4 root-profile logic | Finish the declaration and refusal rules in the baseline and adapter path; keep the public KAT root distinct from qualification and production roots |

H5.3 record completion is now done: the full 1604-byte `esp_ds_data_t` record is
assembled from fresh key material on every run, rebuilt with the pinned
Espressif function under real AES, and verified against OpenSSL. No key or
record fixture is committed.

The H6 protection-closure host model is also done. It validates a sanitised
eFuse observation against the pilot matrix and rejects the frozen Board A
capture, including its unknown protection fields. It is a Class A preflight,
not an H6 hardware result.

Host work never satisfies a hardware phase and never promotes a Class B claim.

### 7.2 Hardware, needs new targets

| Phase | Experiments | Target | Prerequisite |
|---|---|---|---|
| H3-A residual | Repeat the six pre-boot cases with an independent witness | Board B | OTA layout, verified backup, pre-boot read access |
| H4.8 | Root-profile selection, hardware `K_wrap`, AES-GCM record handling, package load, recovery, cross-device rejection | Board B | `ROOT_QUAL_EPHEMERAL` burned, committed identity |
| H4.8g | Production-root functional campaign | Production target | Approved `ROOT_PROD` ceremony |
| H5.8 | `KEY3` provisioning, protection, 384-byte hardware signature, power-loss matrix | Board C | Verified provisioning firmware, cut fixture |
| H6.1 to H6.9 | Protection combinations, wrong `KEY3` protection, premature `WR_DIS.RD_DIS`, unexpected eFuse state, repeated provisioning, Secure Boot digests, flash encryption, encrypted boot | Board C | H5 complete, full baseline |
| H7.1 to H7.11 | Firmware downgrade, model downgrade, interrupted OTA, generation advance, retirement, replica, corrupted state, factory retirement, `KEY5` terminal decommission, persistence, lock constraints | Board B and Board C | H6 complete before the terminal tests |

H7.9 (`KEY5` decommission) is the final hardware experiment. Do not run it on
the only reflashable board.

### 7.3 Cross-device work

HQ-4.12 and the H7 cross-device checks need a second device with a different
identity. That is one reason two new boards are recommended, not one.

## 8. What is needed next

### 8.1 Hardware

- Board B: a reflashable qualification and development target. Burn only a
  qualification `KEY2` root; no Secure Boot, no flash encryption, no `KEY3`.
- Board C: the destructive identity and protection target for `KEY3`, Secure
  Boot, flash encryption and terminal decommission.
- If only one board is available: run H3-A repeat and H4 first, then H5, H6 and
  H7, and accept that the board becomes terminal.

### 8.2 Evidence and authorisation

Before any target is touched:

1. A complete `m4-target-security-baseline/v1` with the declared root profile.
2. A verified full-flash backup, read back and compared.
3. An authorisation that names each irreversible step, not a class of steps.
4. An independent witness for every irreversible step.
5. Board tag, operator, command, artifact hashes and timestamp recorded before
   the step runs.

### 8.3 Production

A production root ceremony is a separate approval. It is not started by this
note, by the repository or by any host gate. The production target must be
characterised with `ROOT_PROD` before use.

## 9. Gate status

| Gate | Status | Reason |
|---|---|---|
| Gate 3 | `BLOCKED` | HQ-3.1 to HQ-3.11 are not all `PASS`; H4.8, H5.8, H6 and the witness gap remain |
| Gate 4 | `BLOCKED` | HQ-4.1 to HQ-4.14 are not all `PASS`; H7 and cross-device work remain |
| Production ceremony | Not started | No approval |
| Decision 3B | Not executed | The H3-B burn was authorised separately and recorded as an automatic first-boot transition |
| Decision 3C / 3D | Not started | No approval |
| M4 completion | Not tagged | Gate 3 and Gate 4 are open |

H3-A and H3-B remain `DATA COMPLETE (UNWITNESSED)`. They are not a Gate 3
exit, and H3-B is not H6.

## 10. Reference index

- `logs/m4/h3/2026-12-12-board-a/DISPOSITION.md`: Board A freeze record.
- `logs/m4/h3/2026-12-12-board-a/h3a/`: six pre-boot cases.
- `logs/m4/h3/2026-12-12-board-a/h3b/`: four-variant Secure Boot matrix.
- `logs/m4/target-baseline/2026-12-12-board-a/`: frozen-state baseline.
- `docs/M4-I3-HARDWARE-QUALIFICATION.md`: hardware phase and gate map.
- `docs/M4-I3-H4-H5-SOFTWARE-PLAN.md`: H4/H5 item tables.
- `docs/M4-I3-REMAINING-WORK.md`: full H3-A to H7 plan and target allocation.
- `docs/M4-I3-TARGET-BASELINE.md`: baseline format and root profiles.
