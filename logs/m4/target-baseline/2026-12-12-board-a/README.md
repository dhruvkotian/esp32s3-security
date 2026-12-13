# Board A frozen-state baseline, 2026-12-12

Status: **CAPTURE COMPLETE. NOT A QUALIFICATION PASS.**

This is a real `m4-target-security-baseline/v1` document assembled from saved,
read-only Board A captures. It is the worked example for the next-target
baseline format and a regression fixture for the frozen board. Assembling it
did not touch the board.

## Inputs

| Input | Source |
|---|---|
| Security state | `logs/m4/h3/2026-12-12-board-a/h3b/security-info-after.txt` |
| Partition table | `test_apps/m4_ota_port_qualification/build/partition_table/partition-table.bin` |
| Application | signed control image, SHA-256 `125f23f2...13d2425ea` |
| Build record | `logs/m4/ota-port-qual/build-check.json` |
| Root identifier | H1 result, public KAT root SHA-256 `630dcd29...1bd710dd` |

## Root profile

`ROOT_KAT_PUBLIC`, consistent. Board A `KEY2` holds the public qualification
KAT root `0x00..0x1f`, not the custody `d_root.bin` and not a production root.
This is why H4.8 cannot be claimed on Board A. The baseline records only the
SHA-256 identifier of the root, not the root itself.

## Captured state

- Secure Boot: enabled, `BLOCK_KEY0` purpose `SECURE_BOOT_DIGEST0`.
- Secure Boot key slots 1 and 2: revoked.
- Secure Download Mode: enabled.
- JTAG: permanently disabled.
- Flash encryption: disabled, `SPI_BOOT_CRYPT_CNT` `0x0`.
- HMAC: `BLOCK_KEY2` purpose `HMAC_UP`, available.
- OTA layout: `otadata` at `0x15000`, `ota_0` at `0x20000`, `ota_1` at
  `0x320000`, no factory slot.
- Application: 217088 bytes, signed control image.

`completeness.complete` is true because every required capture field is
present. It does not mean the board is qualified for H4, H5, H6 or H7.

The copied build record says `hardware_execution: not_run`. That field
describes the build record, not whether the image booted. The signed control
image did boot under Secure Boot v2 and its H3-B transcript is in the adjacent
H3-B pack.

## What this does not show

- No H6 protection closure: flash encryption is disabled and `KEY3` is blank.
- No production or qualification `D_ROOT`: the root is the public KAT vector.
- No H5 hardware signature: `KEY3` is unprovisioned.
- No Secure Download Mode readback of the full eFuse summary.
- No independent witness.

## Reproduce

```
python3 tools/m4_target_baseline.py assemble \
    --board-tag board-a --date 2026-12-12 \
    --security-info logs/m4/h3/2026-12-12-board-a/h3b/security-info-after.txt \
    --key-digests <key0-digest.json> \
    --secure-download-mode enabled \
    --root-profile ROOT_KAT_PUBLIC \
    --hmac-root-digest-sha256 630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd \
    --partition-table test_apps/m4_ota_port_qualification/build/partition_table/partition-table.bin \
    --app <signed-control.bin> \
    --build-record logs/m4/ota-port-qual/build-check.json \
    --chip-revision v0.2 --flash-size 16MB \
    --out baseline.json
```

The key digest JSON is not committed: it contains the enrolled digest value.
The baseline publishes only its SHA-256 identifier.
