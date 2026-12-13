# Fail-closed ESP32-S3 integration records

Sanitised records for the fail-closed integration boot. The narrative,
classification and scope are in
[`docs/HARDWARE-EVIDENCE.md`](../../../docs/HARDWARE-EVIDENCE.md).

| File | Content |
| --- | --- |
| `combined-boot.log` | Full serial log from the boot of the integration image |
| `efuse-before.txt` | Selected eFuse fields read before the run |
| `efuse-after-restore.txt` | The same fields read after the firmware restore |
| `restore-check.txt` | Original bootloader, partition table, otadata and application hashes, with readback hashes for the two written regions |
| `image.sha256` | ELF, BIN and bootloader hashes for the hardware build; only the application was flashed |
| `original-firmware-boot-excerpt.log` | First lines of the restored original firmware boot |
| `flash-id.txt` | Redacted chip and flash identification |

No MAC address, USB serial, board identifier, private key or passphrase is
present in these files. Raw flash backups and unredacted serial captures remain
local at mode 600 and are not part of this repository.

The files are evidence of a non-destructive integration test, not hardware
qualification. No key operation, burn or irreversible state is claimed.
