# H6 protection-closure host model

Status: **CLASS A PREFLIGHT. NOT AN H6 RESULT. GATE 3 REMAINS BLOCKED.**

This note defines the host model implemented by `tools/m4_h6_protection.py`
and gated by `host/check_m4_h6_protection.sh`. The model validates a sanitised
eFuse observation against the pilot matrix in
[`M4-SECURE-BOOT-FE-PLAN.md`](M4-SECURE-BOOT-FE-PLAN.md) sections 4.1 and 4.2.

It does not read a board, burn an eFuse, enable flash encryption or boot an
encrypted image. H6.1 to H6.9 remain hardware tests on Board C. HQ-3.3, HQ-3.5
and HQ-3.8 cannot be satisfied from this model.

## Why a host model

The protection closure is a large matrix of one-way bits. A mistake in the
order or the expected value is expensive on hardware and impossible to undo.
The model makes the expected state executable before the destructive run, and
it gives the frozen Board A capture a concrete negative fixture.

The model is also a review artifact: every expected field is written down in
one place, with the reason it is required.

## Stages

The model is cumulative. A later stage requires everything an earlier stage
requires. The one field that changes across the stage-9 boundary is
`WR_DIS.RD_DIS`, which must be clear before stage 9 and set at stage 9.

| Stage | Additional requirement |
|---|---|
| `key3_provisioned` | `KEY3` is purpose 7, provisioned, read and write protected; the read-disable map is not frozen early |
| `secure_boot_enrolled` | Active and standby digests are enrolled and readable; the empty digest slot is revoked |
| `protection_closed` | The full `RD_DIS` and `WR_DIS` matrix is closed; `KEY5` is still writable; the pilot keeps the ROM download path; `SECURE_VERSION` is 0 |
| `encrypted_boot` | Flash encryption is enabled at the pilot crypt count; the XTS key is protected; the image set is encrypted; a plaintext app is refused |

## Expected matrix

### Key blocks

| Field | Expected at closure | Reason |
|---|---|---|
| `secure_boot.key0_purpose` | 9 | `BLOCK_KEY0` is `SECURE_BOOT_DIGEST0` |
| `secure_boot.key0_readable` | true | The active digest block is not read disabled |
| `secure_boot.key4_purpose` | 10 | `BLOCK_KEY4` is `SECURE_BOOT_DIGEST1` |
| `secure_boot.key4_readable` | true | The standby digest block is not read disabled |
| `secure_boot.slot1_revoked` | false | The standby digest slot is in use |
| `secure_boot.slot2_revoked` | true | The empty digest slot is revoked |
| `flash_encryption.key1_purpose` | 4 | `BLOCK_KEY1` is `XTS_AES_128_KEY` |
| `flash_encryption.key1_read_protected` | true | The XTS key is read disabled |
| `flash_encryption.key1_write_protected` | true | The XTS key is write disabled |
| `key3.purpose` | 7 | `BLOCK_KEY3` is `HMAC_DOWN_DIGITAL_SIGNATURE` |
| `key3.blank` | false | The DS key is provisioned |
| `key3.read_protected` | true | `RD_DIS.BLOCK_KEY3` is set |
| `key3.write_protected` | true | `WR_DIS.BLOCK_KEY3` is set |
| `key5.purpose` | 0 | `BLOCK_KEY5` remains a USER block |
| `key5.purpose_write_protected` | true | The KEY5 purpose is frozen |
| `key5.read_protected` | false | The decommission marker stays readable |
| `key5.write_protected` | false | The marker data stays writable until decommission |

### `RD_DIS`

| Field | Expected | Reason |
|---|---|---|
| `rd_dis.block_key0` | false | Active digest stays readable |
| `rd_dis.block_key1` | true | XTS key is read protected |
| `rd_dis.block_key2` | true | `D_ROOT` HMAC key is read protected |
| `rd_dis.block_key3` | true | DS key is read protected |
| `rd_dis.block_key4` | false | Standby digest stays readable |
| `rd_dis.block_key5` | false | Decommission marker stays readable |
| `rd_dis.block_sys_data2` | false | `BLOCK_SYS_DATA2` stays readable |

### `WR_DIS`

| Field | Expected | Reason |
|---|---|---|
| `wr_dis.rd_dis` | true at closure, false before | The map is frozen only at stage 9 |
| `wr_dis.block_key0` | true | Active digest block is frozen |
| `wr_dis.block_key1` | true | XTS key block is frozen |
| `wr_dis.block_key2` | true | `D_ROOT` key block is frozen |
| `wr_dis.block_key3` | true | DS key block is frozen |
| `wr_dis.block_key4` | true | Standby digest block is frozen |
| `wr_dis.block_key5` | false | Marker data stays writable until decommission |
| `wr_dis.key_purpose_0` to `_5` | true | Every key purpose is frozen |
| `wr_dis.block_usr_data` | true | Unused user data block is frozen |
| `wr_dis.spi_boot_crypt_cnt` | false | Pilot does not freeze the crypt count |
| `wr_dis.secure_boot_en` | false | Pilot does not freeze `SECURE_BOOT_EN` |
| `wr_dis.dis_download_mode` | false | Pilot keeps the UART ROM download path |
| `wr_dis.dis_usb_otg_download_mode` | false | Pilot does not burn the USB OTG bit |

### Platform and boot

| Field | Expected | Reason |
|---|---|---|
| `jtag` | `permanently_disabled` | Pad, USB and soft JTAG paths are closed |
| `download` | `rom_download_available` | Pilot recovery path is kept |
| `secure_version` | 0 | Anti-rollback is not advanced in the pilot |
| `flash_encryption.enabled` | true at `encrypted_boot` | Encryption is on |
| `flash_encryption.spi_boot_crypt_cnt` | 1 | Pilot development profile |
| `flash_encryption.encrypted_partitions` | bootloader, table, app, `m4keys`, `m4ds` | The full image set is encrypted |
| `boot.encrypted_app_booted` | true | The encrypted app boots |
| `boot.plaintext_app_rejected` | true | A plaintext app is refused |

## Input document

The observation schema is `m4-h6-efuse-observation/v1`. It groups the fields
under `secure_boot`, `flash_encryption`, `key3`, `key5`, `rd_dis`, `wr_dis`,
`boot`, plus the top-level `jtag`, `download` and `secure_version`.

A field may be `null` when the board cannot report it. Secure Download Mode
blocks `espefuse.py summary`, so `RD_DIS`, `WR_DIS` and `SECURE_VERSION` are
`null` in the Board A fixture.

## Unknown is not a pass

A missing or null field is reported as `unknown`. The observation is not
closed, and the gate fails. This is the central rule: an unreadable protection
bit is not evidence that the bit is correct.

The Board A fixture is the negative case. It is rejected on the observable
failures:

- `KEY3` is blank and purpose 0;
- flash encryption is disabled;
- the standby digest is absent and slot 1 is revoked;
- the pilot expects the ROM download path, but Board A is in Secure Download
  Mode.

It is also rejected because 35 protection fields are unknown. That is the
correct result: Board A cannot prove protection closure.

## What the model does not cover

- No eFuse burn, readback or bit-level verification. That is H6.1, H6.4, H6.6
  and the HQ-3.8 matrix on Board C.
- No flash encryption, partition encryption or encrypted boot. That is H6.8
  and H6.9.
- No incorrect-protection or premature-freeze recovery. That is H6.2 and H6.3.
- No repeated-provisioning refusal. That is H6.5.
- No production lockdown profile and no `KEY5` decommission. Those are H4.8g
  and H7.9.
- No independent witness.

## Run

```
python3 tools/m4_h6_protection.py --selftest
python3 tools/m4_h6_protection.py \
    --observation logs/m4/gate3-readiness/h6-protection/synthetic-complete.json \
    --stage encrypted_boot
python3 tools/m4_h6_protection.py \
    --observation logs/m4/gate3-readiness/h6-protection/board-a.json \
    --stage encrypted_boot
make check-m4-h6-protection
```

The self-test covers 54 checks: the positive fixtures, the Board A rejection,
every mutation, and a missing-field unknown.

## Gate status

Gate 3 stays `BLOCKED`. H6 remains unexecuted on hardware, and H3-A and H3-B
still lack an independent witness. This model does not change either status.
