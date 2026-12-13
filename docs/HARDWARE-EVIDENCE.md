# Hardware integration evidence: fail-closed ESP32-S3 boot

Status: pass, board restored. Classification: ESP32-S3 integration tested, not
hardware qualified.

Date: 2026-12-13.

## 1. Purpose

Boot a consumer integration image that links the real security provider on an
ESP32-S3 and prove, on the target, that the provider and `model_key` fail closed
when no backend is installed.

This is not a provisioned-provider test. It does not exercise a device key, a
key unwrap, model loading, OTA or any irreversible state. The run is
non-destructive: no eFuse burn, no Secure Boot enrolment, no flash-encryption
activation, and the pre-existing firmware was backed up and restored.

`CAPABILITY-MATRIX.md` places this record at the ESP32-S3 integration level.

## 2. Inputs

| Item | Value |
| --- | --- |
| Security revision | `a2eec2b91f01c325782e096b69fb18ebc55ef465` |
| Consumer application revision | `fc6157e5694532e19ffab7c3cbf09d0b04b1681c` |
| Toolchain | ESP-IDF v5.4.4 |
| Target | `esp32s3` |

The consumer revision is a historical integration build used for this run. It
is recorded as a hash only and is not a current ref of any public repository.
The security revision is an ancestor of the current `main`.

The image links the consumer application and the real provider compiled with
`ESP32S3_SEC_PROVIDER_REAL`. The stub is not compiled.

## 3. Board

| Item | Value |
| --- | --- |
| Chip | ESP32-S3 QFN56, revision v0.2 |
| PSRAM | 8 MB embedded |
| Flash | 16 MB |
| Console | UART0 over a USB-UART bridge, 115200 |
| MAC address | omitted |
| USB serial | omitted |

The board is a lab unit. Its pre-existing firmware is not part of this
evidence. The chip and flash identification is in
`logs/integration/fail-closed-2026-12-13/flash-id.txt`.

## 4. eFuse state

Read before the run, after the run and again after the restore. The three
records are identical.

| Field | Value |
| --- | --- |
| `SECURE_BOOT_EN` | False |
| `SECURE_BOOT_AGGRESSIVE_REVOKE` | False |
| `SPI_BOOT_CRYPT_CNT` | Disable |
| `DIS_DOWNLOAD_MANUAL_ENCRYPT` | False |
| `SOFT_DIS_JTAG` | 0 |
| `RD_DIS` | 0 |
| `WR_DIS` | 0 |
| `KEY_PURPOSE_0` to `KEY_PURPOSE_5` | USER |

No eFuse was burned.

## 5. Build

| Item | Value |
| --- | --- |
| Flash size | 16 MB |
| Flash mode | DIO |
| Flash frequency | 80 MHz |
| Console | UART0, 115200 |
| Main task stack | 16384 bytes |
| ELF SHA-256 | `cbab16474e4faf5f39bf75c079119114f5be1cc4b2fb402b7159715077fc5272` |
| BIN SHA-256 | `919c009672afff6198847299f8557299a6a1d6b000722c4462399084851fb1b2` |

The ELF has exactly one definition of each of:

- `esp32s3_sec_provider_init`
- `esp32s3_sec_provider_install_backend`
- `esp32s3_sec_model_key`

No stub object is present.

A rebuilt harness with the same entry point produced the same provider symbol
layout. The hashes above identify the flashed build only. They are not a
reproducibility claim.

## 6. Flash

Written:

| Address | Content |
| --- | --- |
| `0x10000` | combined application, 177,920 bytes |
| `0xf000` | one otadata selector entry, sequence 3, to boot application slot 0 |

Not written:

- bootloader at `0x0`
- partition table at `0x8000`
- NVS at `0x9000`
- application slot 1 at `0x650000`
- SPIFFS

The existing bootloader and partition table were used.

## 7. Boot result

The board booted the image and printed:

```
I (75) app_init: Project name:     combined_security_runtime
I (97) app_init: ESP-IDF:          v5.4.4
I (101) efuse_init: Chip rev:         v0.2
I (199) main_task: Calling app_main()
COMBINED PASS runtime backend XTENSA_PIE_ASM; provider and model_key fail closed with no backend
COMBINED PASS runtime backend XTENSA_PIE_ASM; provider and model_key fail closed with no backend
```

The boot log reports ELF SHA-256 `cbab16474...`, which matches the built ELF.
The full log is in `logs/integration/fail-closed-2026-12-13/combined-boot.log`.

The PASS line covers:

- the consumer application initialised
- the dot product backend was reported
- the real provider returned `ESP32S3_SEC_ERR_NOT_PROVISIONED`
- a null backend was rejected with `ESP32S3_SEC_ERR_ARGUMENT`
- `esp32s3_sec_model_key()` returned `ESP32S3_SEC_ERR_NOT_PROVISIONED`
- the caller key buffer was zeroed on the failure path

## 8. Restore

Before the run, the low 64 KB region and the 6.4 MB application slot were read
from the board. Only the otadata sector and the application slot were written,
so only those were restored and read again. The bootloader, partition table and
NVS were never written.

| Region | Backup SHA-256 | Readback SHA-256 | Result |
| --- | --- | --- | --- |
| otadata | `f94c5d786a7a8fab06ac5d10e33bf37711a6697636dc037559ea19cc410a17f0` | same | identical |
| application slot 0 | `73736eea699f86d565e5c515ac450500f77ec6d2cd163ddd0a8ee54425f5fcf2` | same | identical |

The bootloader at `0x0` and the partition table at `0x8000` were never written.
Their original hashes are recorded in
`logs/integration/fail-closed-2026-12-13/restore-check.txt` for completeness:
bootloader
`6969c8b9476d2d7db5c995f15426f7d83fcca2ef892a33c3e88c61d0f185a3ee`,
partition table
`9af3af2b74e944337ba85f2b0027ee80df160579a1ab746ba0f95853f618cd60`.

The eFuse summary was read again after the restore and matches the pre-run
record line for line. The board boots its original firmware normally; a short
boot excerpt is in
`logs/integration/fail-closed-2026-12-13/original-firmware-boot-excerpt.log`.

The raw low-region capture was reduced to the original bootloader, partition
table and otadata. The NVS copy was discarded because NVS was never written by
this test. Raw backups are local, mode 600, and are not committed.

## 9. Scope

Tested on the target:

- boot of the integration image
- consumer initialisation and backend report
- provider init failing closed with no backend
- null backend rejection
- `model_key` failing closed and zeroing the caller buffer

Not tested on the target:

- a provisioned provider success path
- a real key unwrap or an installed device backend
- inference, tile execution, model loading or KV cache use
- OTA, lifecycle, decommission or generation advancement
- Secure Boot, flash encryption or any eFuse operation

This is hardware execution evidence for the fail-closed path only. It is kept
separate from the host proofs and from synthetic evidence.
