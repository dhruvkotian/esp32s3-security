# Next-target security baseline

Status: **CAPTURE AND ASSEMBLY PROCEDURE. AUTHORISES NO WRITE, BURN OR BOOT.**

A candidate qualification board must be characterised before any firmware is
flashed or any provisioning decision is taken. The baseline records the chip
identity, security state, eFuse key purposes, enrolled digest identifiers, HMAC
availability, OTA layout and artifact hashes in one document, so the software,
build configuration and device trust state are reviewed together.

The format is `m4-target-security-baseline/v1`, assembled by
`tools/m4_target_baseline.py`. The tool is host-only: it reads saved capture
files and never talks to a board.

## Read-only capture

Run these against the candidate board in download mode. Every command reads;
none writes flash or burns an eFuse.

```
esptool.py --port <port> flash_id
esptool.py --port <port> get_security_info        > security-info.txt
espefuse.py --port <port> summary                 > efuse-summary.txt
esptool.py --port <port> read_flash 0x10000 0x1000 partition-table.bin
```

Record the key digests you intend to compare in `key-digests.json`, for
example `{"BLOCK_KEY0": "<64 hex chars>"}`. The assembler stores only
`digest_sha256_of_digest`, an identifier, not the digest itself.

Hash the test application and its build record with the normal build tooling.
`build-check.json` may carry `idf_version`, `idf_commit`, `compiler`,
`hardware_execution` and `device_package_sha256`.

## Assemble

```
python3 tools/m4_target_baseline.py assemble \
    --board-tag board-next --date 2026-12-12 \
    --security-info security-info.txt \
    --efuse-text efuse-summary.txt \
    --key-digests key-digests.json \
    --secure-download-mode disabled \
    --partition-table partition-table.bin \
    --app build/app.bin --build-record build-check.json \
    --chip-revision v0.2 --flash-size 16MB \
    --out baseline.json
```

`--secure-download-mode` must be stated explicitly; the assembler does not
infer it. A full `espefuse summary` is only readable while Secure Download Mode
is disabled, so a baseline taken after a burn will legitimately lack that
input.

## Root profile

Declare which root the target carries. The assembler refuses an inconsistent
declaration instead of recording a misleading baseline.

| Profile | Rule |
|---|---|
| `ROOT_KAT_PUBLIC` | The HMAC root identifier must equal the public KAT root SHA-256 |
| `ROOT_QUAL_EPHEMERAL` | A root identifier must be present and must differ from the public KAT root |
| `ROOT_PROD` | A root identifier and a production ceremony id must both be present |

Pass `--root-profile` and `--hmac-root-digest-sha256`. The value is the
SHA-256 identifier of the root, not the root. `ROOT_PROD` also requires
`--production-ceremony-id`. An undeclared profile keeps the baseline
incomplete.

A worked example is committed at
`logs/m4/target-baseline/2026-12-12-board-a/`: Board A is `ROOT_KAT_PUBLIC` and
consistent, which is exactly why H4.8 cannot be claimed on it.

## Required fields

The document records:

- chip model, revision and flash size;
- declared root profile and its consistency result;
- Secure Boot and flash-encryption status;
- Secure Download Mode and JTAG status;
- SPI boot crypt count;
- key purposes per `BLOCK_KEYn`;
- enrolled Secure Boot digest identifiers;
- HMAC purpose and availability;
- otadata offset and size, OTA slots and whether a factory slot exists;
- application hash and build-record hashes;
- a `completeness` block that lists every missing input.

## Rule

A baseline with `completeness.complete` false is not a provisioning baseline.
Do not flash, burn or provision a candidate board until the baseline is complete
and its security state matches the intended starting state. A capture that
silently omits a field is worse than a capture that refuses to proceed.

## Sanitisation

MAC addresses are redacted, the output is ASCII only, and no digest value is
published: only the SHA-256 identifier of a digest. Private keys never enter the
baseline.

## Gate

```
host/check_m4_target_baseline.sh
```

The gate runs the assembler self-test, assembles a synthetic baseline, checks
the schema and parsing, proves an incomplete capture is marked incomplete,
proves a MAC is redacted, and proves the tool has no board or write path.
