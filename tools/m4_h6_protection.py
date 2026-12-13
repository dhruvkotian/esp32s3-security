#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Host model of the M4-I3 H6 protection-closure matrix.

This is a Class A preflight model. It validates a sanitised eFuse observation
against the pilot matrix in `docs/M4-SECURE-BOOT-FE-PLAN.md` sections 4.1 and
4.2. It does not read a board, does not burn anything, and cannot satisfy
HQ-3.3, HQ-3.5 or HQ-3.8. The hardware campaign on Board C remains the only
source of an H6 result.

The model has four cumulative stages:

  key3_provisioned      KEY3 is purpose 7, read and write protected, and the
                        read-disable map is not frozen early.
  secure_boot_enrolled  Active and standby digests are enrolled and readable,
                        and the empty digest slot is revoked.
  protection_closed     The full RD_DIS and WR_DIS matrix is closed, KEY5 is
                        still writable, the pilot keeps the ROM download path,
                        and SECURE_VERSION is raw 0.
  encrypted_boot        Flash encryption is enabled with the pilot crypt
                        count, the XTS key is protected, the bootloader,
                        partition table, app, m4keys and m4ds are encrypted,
                        and a plaintext app is refused.

A missing or null field is never a pass. It is reported as unknown, and the
observation is not closed. That is what makes the frozen Board A capture a
useful negative fixture: Secure Download Mode hides RD_DIS and WR_DIS, so the
protection state cannot be proven from it.

  python3 tools/m4_h6_protection.py --selftest
  python3 tools/m4_h6_protection.py --observation FILE --stage STAGE
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FIXTURE_DIR = REPO / "logs/m4/gate3-readiness/h6-protection"
SCHEMA = "m4-h6-efuse-observation/v1"
STAGES = ("key3_provisioned", "secure_boot_enrolled", "protection_closed",
          "encrypted_boot")

S1 = frozenset(STAGES)
S2 = frozenset(STAGES[1:])
S3 = frozenset(STAGES[2:])
S4 = frozenset(STAGES[3:])
# The read-disable map must be unfrozen before stage 9 and frozen at stage 9,
# so this field has a different expectation on either side of the boundary.
S_EARLY = frozenset({"key3_provisioned", "secure_boot_enrolled"})

# Field paths and expected values from the pilot matrix. A callable expectation
# receives the observed value and returns True or False.
CHECKS = [
    # Stage 1: KEY3 identity and the minimum closure around it.
    ("key3.purpose", 7, S1,
     "KEY3 carries HMAC_DOWN_DIGITAL_SIGNATURE"),
    ("key3.blank", False, S1, "KEY3 is provisioned"),
    ("key3.read_protected", True, S1, "RD_DIS.BLOCK_KEY3 is set"),
    ("key3.write_protected", True, S1, "WR_DIS.BLOCK_KEY3 is set"),
    ("rd_dis.block_key3", True, S1, "the KEY3 read-disable bit is set"),
    ("wr_dis.block_key3", True, S1, "the KEY3 block cannot be rewritten"),
    ("wr_dis.key_purpose_3", True, S1, "the KEY3 purpose is frozen"),
    ("wr_dis.rd_dis", False, S_EARLY,
     "the read-disable map is not frozen before stage 9"),
    ("secure_boot.enabled", True, S1, "SECURE_BOOT_EN is set"),
    ("jtag", "permanently_disabled", S1, "all JTAG paths are disabled"),
    ("secure_boot.key0_purpose", 9, S1, "KEY0 is SECURE_BOOT_DIGEST0"),
    ("secure_boot.key0_readable", True, S1,
     "the active digest block stays readable"),

    # Stage 2: the active and standby Secure Boot digests.
    ("secure_boot.key4_purpose", 10, S2, "KEY4 is SECURE_BOOT_DIGEST1"),
    ("secure_boot.key4_readable", True, S2,
     "the standby digest block stays readable"),
    ("secure_boot.slot1_revoked", False, S2,
     "the standby digest slot is not revoked"),
    ("secure_boot.slot2_revoked", True, S2, "the empty digest slot is revoked"),

    # Stage 3: full read and write protection closure.
    ("rd_dis.block_key1", True, S3, "the XTS key is read protected"),
    ("rd_dis.block_key2", True, S3, "the D_ROOT HMAC key is read protected"),
    ("rd_dis.block_key0", False, S3, "the active digest stays readable"),
    ("rd_dis.block_key4", False, S3, "the standby digest stays readable"),
    ("rd_dis.block_key5", False, S3, "the KEY5 block stays readable"),
    ("rd_dis.block_sys_data2", False, S3, "BLOCK_SYS_DATA2 stays readable"),
    ("wr_dis.block_key0", True, S3, "the active digest block is frozen"),
    ("wr_dis.block_key1", True, S3, "the XTS key block is frozen"),
    ("wr_dis.block_key2", True, S3, "the D_ROOT key block is frozen"),
    ("wr_dis.block_key4", True, S3, "the standby digest block is frozen"),
    ("wr_dis.block_key5", False, S3,
     "the KEY5 data stays writable until decommission"),
    ("wr_dis.key_purpose_0", True, S3, "KEY0 purpose is frozen"),
    ("wr_dis.key_purpose_1", True, S3, "KEY1 purpose is frozen"),
    ("wr_dis.key_purpose_2", True, S3, "KEY2 purpose is frozen"),
    ("wr_dis.key_purpose_4", True, S3, "KEY4 purpose is frozen"),
    ("wr_dis.key_purpose_5", True, S3, "KEY5 purpose is frozen"),
    ("wr_dis.block_usr_data", True, S3, "BLOCK_USR_DATA is frozen"),
    ("wr_dis.rd_dis", True, S3, "the read-disable map is frozen at stage 9"),
    ("wr_dis.spi_boot_crypt_cnt", False, S3,
     "the pilot does not freeze the crypt count"),
    ("wr_dis.secure_boot_en", False, S3,
     "the pilot does not freeze SECURE_BOOT_EN"),
    ("wr_dis.dis_download_mode", False, S3,
     "the pilot keeps the UART ROM download path"),
    ("wr_dis.dis_usb_otg_download_mode", False, S3,
     "the pilot does not burn the USB OTG download bit"),
    ("key5.purpose", 0, S3, "KEY5 is a USER-purpose block"),
    ("key5.purpose_write_protected", True, S3, "the KEY5 purpose is frozen"),
    ("key5.read_protected", False, S3, "the KEY5 block stays readable"),
    ("key5.write_protected", False, S3, "the KEY5 data stays writable"),
    ("download", "rom_download_available", S3,
     "the pilot keeps the ROM download path for recovery"),
    ("secure_version", 0, S3, "SECURE_VERSION is raw 0"),

    # Stage 4: flash encryption and the encrypted boot path.
    ("flash_encryption.enabled", True, S4, "flash encryption is enabled"),
    ("flash_encryption.spi_boot_crypt_cnt", 1, S4,
     "the pilot crypt count is 1"),
    ("flash_encryption.key1_purpose", 4, S4,
     "KEY1 is the XTS_AES_128 key"),
    ("flash_encryption.key1_read_protected", True, S4,
     "the XTS key is read protected"),
    ("flash_encryption.key1_write_protected", True, S4,
     "the XTS key is write protected"),
    ("flash_encryption.encrypted_partitions",
     lambda value: isinstance(value, list) and
     {"bootloader", "partition_table", "app", "m4keys", "m4ds"}.issubset(value),
     S4, "the bootloader, table, app, m4keys and m4ds are encrypted"),
    ("boot.encrypted_app_booted", True, S4,
     "the signed and encrypted app boots"),
    ("boot.plaintext_app_rejected", True, S4,
     "a plaintext app is rejected"),
]


class ProtectionError(Exception):
    pass


def get_field(observation: dict, path: str):
    current = observation
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return (False, None)
        current = current[part]
    return (True, current)


def describe(expected) -> str:
    if callable(expected):
        return "a complete encrypted partition set"
    return json.dumps(expected)


def validate(observation: dict, stage: str) -> dict:
    if stage not in STAGES:
        raise ProtectionError(f"unknown stage {stage!r}")
    if observation.get("schema") != SCHEMA:
        raise ProtectionError("wrong observation schema")

    checks = []
    failures = []
    unknown = []
    for path, expected, stages, note in CHECKS:
        if stage not in stages:
            continue
        present, observed = get_field(observation, path)
        if not present or observed is None:
            unknown.append(path)
            checks.append({
                "field": path,
                "expected": describe(expected),
                "observed": None,
                "ok": False,
                "reason": "unknown: the observation does not carry this field",
            })
            continue
        ok = bool(expected(observed)) if callable(expected) else observed == expected
        if not ok:
            failures.append(path)
        checks.append({
            "field": path,
            "expected": describe(expected),
            "observed": observed,
            "ok": ok,
            "reason": note if ok else "observed value violates the closure",
        })

    closed = not failures and not unknown
    return {
        "schema": "m4-h6-protection-result/v1",
        "stage": stage,
        "closed": closed,
        "checks": checks,
        "failures": failures,
        "unknown": unknown,
        "summary": {
            "passed": sum(1 for check in checks if check["ok"]),
            "failed": len(failures),
            "unknown": len(unknown),
            "total": len(checks),
        },
    }


def load(path: Path) -> dict:
    if not path.is_file():
        raise ProtectionError(f"{path} is missing")
    return json.loads(path.read_text())


def mutate(base: dict, path: str, value) -> dict:
    observation = copy.deepcopy(base)
    current = observation
    parts = path.split(".")
    for part in parts[:-1]:
        current = current[part]
    current[parts[-1]] = value
    return observation


def selftest() -> int:
    complete = load(FIXTURE_DIR / "synthetic-complete.json")
    board_a = load(FIXTURE_DIR / "board-a.json")
    checks = 0
    failures = 0

    def expect(name: str, condition: bool) -> None:
        nonlocal checks, failures
        checks += 1
        if not condition:
            failures += 1
            print(f"FAIL  {name}")

    for stage in ("key3_provisioned", "secure_boot_enrolled"):
        early = mutate(complete, "wr_dis.rd_dis", False)
        result = validate(early, stage)
        expect(f"the early synthetic state closes {stage}", result["closed"])
    for stage in ("protection_closed", "encrypted_boot"):
        result = validate(complete, stage)
        expect(f"the complete synthetic state closes {stage}", result["closed"])

    result = validate(board_a, "encrypted_boot")
    expect("the Board A capture is not closed", not result["closed"])
    for path in ("flash_encryption.enabled", "key3.purpose", "key3.blank",
                 "download"):
        expect(f"the Board A capture fails {path}", path in result["failures"])
    expect("the Board A capture has unknown protection fields",
           len(result["unknown"]) > 0)

    cases = [
        ("wrong KEY3 purpose", "encrypted_boot", "key3.purpose", 0),
        ("blank KEY3", "encrypted_boot", "key3.blank", True),
        ("unprotected KEY3 read", "encrypted_boot",
         "key3.read_protected", False),
        ("unprotected KEY3 write", "encrypted_boot",
         "key3.write_protected", False),
        ("cleared KEY3 RD_DIS", "encrypted_boot", "rd_dis.block_key3", False),
        ("early RD_DIS freeze", "key3_provisioned", "wr_dis.rd_dis", True),
        ("missing standby digest", "secure_boot_enrolled",
         "secure_boot.key4_purpose", 0),
        ("revoked standby slot", "secure_boot_enrolled",
         "secure_boot.slot1_revoked", True),
        ("unfrozen active digest", "protection_closed",
         "wr_dis.block_key0", False),
        ("readable XTS key", "protection_closed", "rd_dis.block_key1", False),
        ("frozen KEY5 data", "protection_closed", "wr_dis.block_key5", True),
        ("readable KEY5 block", "protection_closed",
         "key5.read_protected", True),
        ("secure download mode", "protection_closed", "download",
         "secure_download_mode"),
        ("advanced SECURE_VERSION", "protection_closed", "secure_version", 1),
        ("JTAG enabled", "protection_closed", "jtag", "enabled"),
        ("flash encryption off", "encrypted_boot",
         "flash_encryption.enabled", False),
        ("zero crypt count", "encrypted_boot",
         "flash_encryption.spi_boot_crypt_cnt", 0),
        ("wrong crypt count", "encrypted_boot",
         "flash_encryption.spi_boot_crypt_cnt", 2),
        ("unprotected XTS key", "encrypted_boot",
         "flash_encryption.key1_read_protected", False),
        ("missing encrypted partition", "encrypted_boot",
         "flash_encryption.encrypted_partitions",
         ["bootloader", "partition_table", "app"]),
        ("plaintext app accepted", "encrypted_boot",
         "boot.plaintext_app_rejected", False),
    ]
    for name, stage, path, value in cases:
        result = validate(mutate(complete, path, value), stage)
        expect(f"{name} is rejected", not result["closed"])
        expect(f"{name} names {path}", path in result["failures"])

    missing = mutate(complete, "wr_dis.block_key1", None)
    result = validate(missing, "protection_closed")
    expect("a missing protection field is not closed", not result["closed"])
    expect("a missing protection field is unknown",
           "wr_dis.block_key1" in result["unknown"])

    print(f"{checks} checks, {failures} failure(s)")
    return 0 if failures == 0 else 1


def render(result: dict) -> str:
    lines = []
    lines.append(f"stage: {result['stage']}")
    lines.append(f"closed: {'yes' if result['closed'] else 'NO'}")
    summary = result["summary"]
    lines.append(f"checks: {summary['total']}, passed: {summary['passed']}, "
                 f"failed: {summary['failed']}, unknown: {summary['unknown']}")
    for check in result["checks"]:
        if check["ok"]:
            continue
        mark = "UNKNOWN" if check["observed"] is None else "FAIL"
        lines.append(f"  {mark}  {check['field']}: expected "
                     f"{check['expected']}, observed {check['observed']}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--selftest", action="store_true",
                        help="run the fixture and mutation matrix")
    parser.add_argument("--observation", type=Path,
                        help="a sanitised eFuse observation JSON")
    parser.add_argument("--stage", choices=STAGES,
                        help="the closure stage to require")
    parser.add_argument("--json", action="store_true",
                        help="emit the full result document")
    args = parser.parse_args()

    try:
        if args.selftest:
            return selftest()
        if args.observation is None or args.stage is None:
            parser.error("choose --selftest or --observation and --stage")
        result = validate(load(args.observation), args.stage)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(render(result))
        return 0 if result["closed"] else 1
    except ProtectionError as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
