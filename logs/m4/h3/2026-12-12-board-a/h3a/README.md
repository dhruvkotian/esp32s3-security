# H3-A pre-boot otadata evidence, 2026-12-12

Status: **DATA COMPLETE, UNWITNESSED; SIGNATURE ENFORCEMENT STILL BLOCKED.**

This pack records the six pre-boot OTA metadata cases on `board-a`. It was
produced after an explicit operator authorisation to use and, if required,
sacrifice Board A. That is a deviation from the preparation pack's default of a
separate sacrificial board; the deviation is recorded in `results.json`.

The board was reflashed to the dedicated H3 layout (`otadata 0x15000`, `ota_0
0x20000`, `ota_1 0x320000`), ran the six cases, and was then restored from the
verified full-flash backup. The restore read hash equals the backup hash:
`7ab98a645b4899fc10b6eee5fc46ed1ed109401496874025e0d1ef52a8f1a508`.

## Method

For each case the crafted 8 KiB otadata image was written with
`--after no_reset`, read back before any boot, then the board was reset and the
read-only observer transcript captured. Each case therefore has a pre-boot
sector image and a post-boot transcript. The comparison is in `results.json`.

## Results

| Case | Pre-boot | Post-boot | Verdict |
|---|---|---|---|
| erased | both entries erased | slot0 seq=1 VALID, bootloader set seq | rewritten |
| valid-sequence | slot0 seq=1 VALID | unchanged, boots slot0 | match |
| lone-pending-verify | slot0 seq=1 PENDING_VERIFY | slot0 state ABORTED | rewritten |
| invalid-crc | slot0 seq=5 VALID, slot1 seq=6 bad CRC | unchanged, boots slot0 | match |
| both-populated | slot0 seq=1 VALID, slot1 seq=2 VALID | unchanged, boots slot1 | match |
| conflicting-metadata | seq=3 duplicated, slot0 VALID, slot1 INVALID | unchanged, boots slot0 | match |

Two findings matter. An erased otadata is initialised to `seq=1 VALID` by the
bootloader before the application runs. A lone `PENDING_VERIFY` entry becomes
`ABORTED`, not `VALID`, because the read-only observer never confirms the
image. The earlier post-boot-only observation could not see either transition.

## What this does not show

- No secure-boot signature result. Board A has Secure Boot disabled; H3-B is a
  separate run.
- No independent witness. The pack is a single-operator record. The validator
  reports `INCOMPLETE` for that reason, not because a case failed.
- The image descriptor and checksum tiers are not exercised by these six
  metadata cases; they remain covered by the earlier H3 observation pack.

## Validate

```
python3 tools/m4_h3_evidence_check.py check --pack logs/m4/h3/2026-12-12-board-a/h3a
```

Expected: 52 pass, 0 fail, 1 incomplete (witness).
