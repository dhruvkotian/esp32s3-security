# H3-B Secure Boot v2 signature evidence, 2026-12-12

Status: **DATA COMPLETE, UNWITNESSED. GATE 3 REMAINS BLOCKED.**

This pack records Secure Boot v2 signature enforcement on `board-a`. The
operator authorised the irreversible eFuse burn on 2026-12-12 and accepted that
the board becomes signed-boot only.

## What was enrolled

- Scheme: Secure Boot v2, RSA-3072, RSA-PSS.
- `BLOCK_KEY0` purpose `SECURE_BOOT_DIGEST0`; the enrolled digest is the
  SHA-256 of key A's public key, recorded in `results.json`.
- `SECURE_BOOT_EN` set; `ENABLE_SECURITY_DOWNLOAD` set by the same provisioning
  profile, so `espefuse summary` and `read_flash` are now blocked on this board.

## Deviation: the eFuses were burned on first boot

The secure build enables `CONFIG_SECURE_BOOT` and
`CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE`. On the first boot of the signed
image the ESP-IDF 5.4.4 bootloader burned the key digest, `SECURE_BOOT_EN` and
`ENABLE_SECURITY_DOWNLOAD` automatically. This happened before an explicit
`espefuse burn_key_digest` could run, so the planned "enrol, prove the control
boots with enforcement still off, then enable" sequence collapsed into one
first boot.

Consequences recorded honestly:

- The control image was host-verified before flashing, and its post-enrolment
  boot is recorded. There is no enforcement-off control boot.
- A full post-burn `espefuse summary` is unreadable. The after state is the ROM
  `get_security_info` output in `security-info-after.txt`: `BLOCK_KEY0` is
  `SECURE_BOOT_DIGEST0`, Secure Boot is enabled, keys 1 and 2 are revoked,
  flash encryption is disabled and JTAG is permanently disabled.

## Matrix

| Variant | Signed with | Observed ROM result | Application |
|---|---|---|---|
| control | key A | accepted, signature verified | ran |
| modified (checksum-fixed) | key A | `image valid, signature bad` | did not run |
| wrong-key | key B | `Secure Boot V2 verification failed` | did not run |
| invalid-block | key A | `No signature block magic byte ... not V2 signed` | did not run |

The row that matters is `modified`: one payload byte was flipped and the ESP
image checksum and simple hash were recomputed, while the signature block was
left untouched. The bootloader therefore reached the signature check and
rejected the image as **structurally valid but wrongly signed**. That is a
signature-enforcement rejection, not a checksum rejection.

The prepared `modified.bin` (the tool flips a byte without recomputing the
checksum) was rejected earlier at `Checksum failed`, so it is recorded as a
supplementary run with `verdict: inconclusive` for signature enforcement. It is
not collapsed into the signature result.

## Key destruction

Both private keys were overwritten over their full length with random bytes,
synced, and unlinked. No `.pem` file remains under `$WORK`, no H3-B key
is tracked or present in git history, and `build-secure` contains no key file.
The destroyed public-key digests are recorded in `results.json`.

## Validate

```
python3 tools/m4_h3_evidence_check.py check --pack logs/m4/h3/2026-12-12-board-a/h3b
```

Expected: 46 pass, 0 fail, 1 incomplete. The incomplete item is the absent
independent witness; the signature results themselves pass every structural and
claim rule.

## What this does not show

- No independent witness. This is a single-operator record.
- No production key ceremony and no production root. Key A was ephemeral and is
  destroyed.
- Gate 3 is still blocked by H4.8, H5.8, the witness gap and the remaining
  readiness items.
