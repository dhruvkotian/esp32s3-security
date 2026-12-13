# H6 protection-closure host fixtures

These fixtures drive `tools/m4_h6_protection.py`, the host model of the pilot
eFuse protection matrix. They are Class A inputs. They do not read a board, do
not burn anything and do not satisfy H6 or Gate 3.

## Files

| File | Purpose |
|---|---|
| `synthetic-complete.json` | A fully closed synthetic pilot state. It represents the expected post-H6 shape, not any real board. It is the positive fixture. |
| `board-a.json` | The frozen Board A capture. It is partial: Secure Download Mode hides `RD_DIS`, `WR_DIS` and `SECURE_VERSION`. It is the negative fixture and must never be accepted as closed. |

## Stages

The model is cumulative. A later stage requires everything an earlier stage
requires, except `WR_DIS.RD_DIS`, which must be clear before stage 9 and set at
stage 9.

| Stage | What it adds |
|---|---|
| `key3_provisioned` | `KEY3` is purpose 7, provisioned, read and write protected, and the read-disable map is not frozen early |
| `secure_boot_enrolled` | Active and standby digests are enrolled and readable, and the empty digest slot is revoked |
| `protection_closed` | The full `RD_DIS` and `WR_DIS` matrix is closed, `KEY5` is still writable, the pilot keeps the ROM download path, and `SECURE_VERSION` is 0 |
| `encrypted_boot` | Flash encryption is enabled at the pilot crypt count, the XTS key is protected, the image set is encrypted, and a plaintext app is refused |

## Unknown is not a pass

A missing or null field is reported as `unknown` and makes the observation not
closed. That is deliberate: the Board A capture cannot prove `RD_DIS` or
`WR_DIS` because Secure Download Mode blocks the full summary. Treating an
absent field as satisfied would turn an unreadable state into a false pass.

Board A is rejected on the fields that are observable, including `KEY3` blank
and purpose 0, flash encryption disabled, the standby digest absent, and
Secure Download Mode enabled. It is also rejected because 35 protection fields
are unknown.

## Scope

The model covers the qualification pilot:

- `SPI_BOOT_CRYPT_CNT` = 1.
- `WR_DIS.RD_DIS` frozen at stage 9.
- `WR_DIS.SPI_BOOT_CRYPT_CNT` and `WR_DIS.SECURE_BOOT_EN` clear.
- The UART0 ROM download path kept for recovery.

It does not model the production lockdown profile, the `KEY5` decommission
marker, an eFuse burn, an eFuse readback, flash encryption, or an encrypted
boot. Those remain H6.1 to H6.9 and H7.9 on Board C.

## Run

```
python3 tools/m4_h6_protection.py --selftest
python3 tools/m4_h6_protection.py \
    --observation logs/m4/gate3-readiness/h6-protection/synthetic-complete.json \
    --stage encrypted_boot
make check-m4-h6-protection
```
