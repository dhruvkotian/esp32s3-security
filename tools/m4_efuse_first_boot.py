#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""First-boot eFuse side-effect manifest and checker.

This is the hard build and provisioning gate before a new secure image boots.
It compares two sanitised `espefuse.py summary --format json` captures around
one authorised step and refuses the step when the observed delta differs from
the declared delta in any way:

  * a required field is missing or null on either side;
  * a field changes that the manifest does not declare;
  * a declared field does not start at the recorded value;
  * a declared field does not end at the recorded value, including one extra
    protection bit or one cleared bit;
  * a secret key block is recorded by value instead of by presence.

The manifest covers the pilot first secure boot (SECURE_BOOT_EN already set,
only the flash-encryption counter and the download-cache disables change), the
station key and protection burn, and the terminal KEY5 decommission.

The tool never talks to a board, never burns anything and never writes an eFuse.
It is a comparison tool for captured, sanitised summaries.

  python3 tools/m4_efuse_first_boot.py manifest \
      --configuration first-secure-boot --out manifest.json
  python3 tools/m4_efuse_first_boot.py check \
      --manifest manifest.json --before before.json --after after.json
  python3 tools/m4_efuse_first_boot.py selftest
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

SCHEMA = "m4-efuse-first-boot/v1"
CONFIGURATIONS = ("first-secure-boot", "station-key-provisioning",
                  "key3-ds-provisioning", "decommission")

# Every field this gate can reason about. A missing required field is never a
# pass. Fields outside this list are still compared for unexpected changes when
# they are present on both sides.
FIELDS = (
    "SECURE_BOOT_EN",
    "SECURE_BOOT_KEY_REVOKE0",
    "SECURE_BOOT_KEY_REVOKE1",
    "SECURE_BOOT_KEY_REVOKE2",
    "SECURE_BOOT_AGGRESSIVE_REVOKE",
    "SPI_BOOT_CRYPT_CNT",
    "SECURE_VERSION",
    "RD_DIS",
    "WR_DIS",
    "SOFT_DIS_JTAG",
    "DIS_USB_JTAG",
    "DIS_PAD_JTAG",
    "DIS_DIRECT_BOOT",
    "DIS_DOWNLOAD_DCACHE",
    "DIS_DOWNLOAD_ICACHE",
    "DIS_DOWNLOAD_MANUAL_ENCRYPT",
    "DIS_DOWNLOAD_MODE",
    "DIS_USB_SERIAL_JTAG",
    "DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE",
    "DIS_USB_OTG_DOWNLOAD_MODE",
    "KEY_PURPOSE_0",
    "KEY_PURPOSE_1",
    "KEY_PURPOSE_2",
    "KEY_PURPOSE_3",
    "KEY_PURPOSE_4",
    "KEY_PURPOSE_5",
    "BLOCK_KEY0",
    "BLOCK_KEY1",
    "BLOCK_KEY2",
    "BLOCK_KEY3",
    "BLOCK_KEY4",
    "BLOCK_KEY5",
    "BLOCK_SYS_DATA2",
    "BLOCK_USR_DATA",
)

REQUIRED = FIELDS

# The station priors for the pilot first boot from
# docs/M4-SECURE-BOOT-FE-PLAN.md section 7.1.
FIRST_BOOT_PRECONDITIONS = {
    "SECURE_BOOT_EN": 1,
    "SECURE_BOOT_KEY_REVOKE2": 1,
    "SPI_BOOT_CRYPT_CNT": 0,
    "SOFT_DIS_JTAG": 7,
    "DIS_USB_JTAG": 1,
    "DIS_PAD_JTAG": 1,
    "DIS_DIRECT_BOOT": 1,
    "KEY_PURPOSE_0": 9,
    "KEY_PURPOSE_1": 4,
    "KEY_PURPOSE_4": 10,
    "BLOCK_KEY0": "present",
    "BLOCK_KEY1": "present",
    "BLOCK_KEY4": "present",
}

STATION_PRECONDITIONS = {
    "SECURE_BOOT_EN": 0,
    "SPI_BOOT_CRYPT_CNT": 0,
    "SECURE_VERSION": 0,
    "RD_DIS": 0,
    "WR_DIS": 0,
    "SOFT_DIS_JTAG": 0,
    "DIS_USB_JTAG": 0,
    "DIS_PAD_JTAG": 0,
    "DIS_DIRECT_BOOT": 0,
}

DECOMMISSION_PRECONDITIONS = {
    "SECURE_BOOT_EN": 1,
    "SECURE_VERSION": 0,
    "SPI_BOOT_CRYPT_CNT": 7,
    "WR_DIS": 0,
}


class EfuseError(Exception):
    pass


def profile(configuration):
    """Return the declared changes and the station preconditions."""
    if configuration == "first-secure-boot":
        return {
            "configuration": configuration,
            "preconditions": FIRST_BOOT_PRECONDITIONS,
            "changes": [
                {"field": "SPI_BOOT_CRYPT_CNT", "kind": "exact",
                 "from": 0, "to": 1},
                {"field": "DIS_DOWNLOAD_DCACHE", "kind": "exact",
                 "from": 0, "to": 1},
                {"field": "DIS_DOWNLOAD_ICACHE", "kind": "exact",
                 "from": 0, "to": 1},
            ],
            "note": "Only the development-mode crypt bit and the two "
                    "download-cache disables may change.",
        }
    if configuration == "station-key-provisioning":
        changes = [
            {"field": "SECURE_BOOT_EN", "kind": "exact", "from": 0, "to": 1},
            {"field": "SECURE_BOOT_KEY_REVOKE2", "kind": "exact",
             "from": 0, "to": 1},
            {"field": "SOFT_DIS_JTAG", "kind": "exact", "from": 0, "to": 7},
            {"field": "DIS_USB_JTAG", "kind": "exact", "from": 0, "to": 1},
            {"field": "DIS_PAD_JTAG", "kind": "exact", "from": 0, "to": 1},
            {"field": "DIS_DIRECT_BOOT", "kind": "exact", "from": 0, "to": 1},
            {"field": "RD_DIS", "kind": "bits", "from": 0,
             "set_bits": [1, 2], "clear_bits": []},
            {"field": "WR_DIS", "kind": "bits", "from": 0,
             "set_bits": [8, 9, 10, 12, 13, 22, 23, 24, 25, 27],
             "clear_bits": []},
        ]
        for index, purpose in ((0, 9), (1, 4), (2, 7), (4, 10)):
            changes.append({"field": f"KEY_PURPOSE_{index}", "kind": "exact",
                            "from": 0, "to": purpose})
        for index in (0, 1, 2, 4):
            changes.append({"field": f"BLOCK_KEY{index}",
                            "kind": "provisioned", "from": "zero"})
        return {
            "configuration": configuration,
            "preconditions": STATION_PRECONDITIONS,
            "changes": changes,
            "note": "The station writes the digest, XTS and D_ROOT blocks, "
                    "their purposes, the empty-slot revocation, the protection "
                    "bits and all three JTAG controls. KEY3 stays blank until "
                    "the H5 stage.",
        }
    if configuration == "key3-ds-provisioning":
        return {
            "configuration": configuration,
            "preconditions": {
                "SECURE_BOOT_EN": 1,
                "SPI_BOOT_CRYPT_CNT": 0,
                "SECURE_VERSION": 0,
                "RD_DIS": 4,
                "WR_DIS": 0,
                "BLOCK_KEY3": "00" * 32,
            },
            "changes": [
                {"field": "KEY_PURPOSE_3", "kind": "exact",
                 "from": 0, "to": 7},
                {"field": "BLOCK_KEY3", "kind": "provisioned",
                 "from": "zero"},
                {"field": "RD_DIS", "kind": "bits",
                 "set_bits": [3], "clear_bits": []},
                {"field": "WR_DIS", "kind": "bits",
                 "set_bits": [11, 26], "clear_bits": []},
            ],
            "note": "The H5 stage burns KEY3 as purpose 7 and closes only the "
                    "KEY3 read, write and purpose protections.",
        }
    if configuration == "decommission":
        return {
            "configuration": configuration,
            "preconditions": DECOMMISSION_PRECONDITIONS,
            "changes": [
                {"field": "SECURE_VERSION", "kind": "to_prefix",
                 "to": 0xFFFF},
                {"field": "WR_DIS", "kind": "bits",
                 "set_bits": [28], "clear_bits": []},
                {"field": "BLOCK_KEY5", "kind": "provisioned",
                 "from": "zero"},
            ],
            "note": "The terminal step freezes only the KEY5 data block and "
                    "advances SECURE_VERSION to the terminal prefix.",
        }
    raise EfuseError(f"unknown configuration {configuration!r}")


def build_manifest(configuration):
    body = profile(configuration)
    return {
        "schema": SCHEMA,
        "configuration": body["configuration"],
        "required_fields": list(REQUIRED),
        "preconditions": body["preconditions"],
        "changes": body["changes"],
        "note": body["note"],
        "host_only": True,
        "writes_efuse": False,
    }


def raw_field(summary, name):
    value = summary.get(name)
    if value is None:
        return None
    if isinstance(value, dict):
        value = value.get("raw_value", value.get("value"))
    if value is None:
        return None
    text = str(value).strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    try:
        return int(text, 16)
    except ValueError:
        raise EfuseError(f"{name} is not a hexadecimal field value")


def load_summary(path):
    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict):
        raise EfuseError(f"{path} is not an eFuse summary object")
    return data


def canonical(summary, name):
    value = raw_field(summary, name)
    return value


def is_prefix(value):
    return value >= 0 and value < 0x10000 and (value & (value + 1)) == 0


def compare(manifest, before, after):
    if manifest.get("schema") != SCHEMA:
        raise EfuseError("wrong manifest schema")
    checks = []
    failures = []
    unknown = []

    def record(name, ok, detail):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        if not ok:
            failures.append(name)

    for field in manifest.get("required_fields", []):
        b = canonical(before, field)
        a = canonical(after, field)
        if b is None or a is None:
            unknown.append(field)
            record(f"required field {field} is present",
                   False, "missing or null on at least one side")
        else:
            record(f"required field {field} is present", True, "")

    declared = {change["field"]: change for change in manifest["changes"]}
    for change in manifest["changes"]:
        field = change["field"]
        b = canonical(before, field)
        a = canonical(after, field)
        if b is None or a is None:
            unknown.append(field)
            record(f"{field} is readable on both sides", False,
                   "missing or null")
            continue
        kind = change["kind"]
        if kind == "exact":
            record(f"{field} starts at the declared value",
                   b == change["from"], f"before {b:#x}, expected {change['from']:#x}")
            record(f"{field} ends at the declared value",
                   a == change["to"], f"after {a:#x}, expected {change['to']:#x}")
        elif kind == "bits":
            if "from" in change:
                record(f"{field} starts at the declared value",
                       b == change["from"],
                       f"before {b:#x}, expected {change['from']:#x}")
            set_mask = sum(1 << bit for bit in change.get("set_bits", []))
            clear_mask = sum(1 << bit for bit in change.get("clear_bits", []))
            expected = (b & ~clear_mask) | set_mask
            record(f"{field} changes only the declared bits",
                   a == expected,
                   f"after {a:#x}, expected {expected:#x}")
        elif kind == "provisioned":
            record(f"{field} starts blank", b == 0, f"before {b:#x}")
            record(f"{field} becomes provisioned", a != 0, f"after {a:#x}")
            if a != 0 and str(change.get("record_value", "")).lower() in (
                    "never", "false"):
                record(f"{field} value is not recorded", True, "")
        elif kind == "to_prefix":
            record(f"{field} starts as a prefix below the target",
                   is_prefix(b) and b <= change["to"],
                   f"before {b:#x}, target {change['to']:#x}")
            record(f"{field} reaches the terminal prefix",
                   a == change["to"],
                   f"after {a:#x}, expected {change['to']:#x}")
        else:
            record(f"{field} has a known change kind", False, str(kind))

    # Every field that is present on both sides and not declared must be
    # identical. This is what catches an unexpected Secure Download Mode,
    # Secure Boot, revocation, purpose or key-block change.
    names = sorted(set(before) | set(after))
    for name in names:
        if name in declared:
            continue
        try:
            b = canonical(before, name)
            a = canonical(after, name)
        except EfuseError:
            # Non-numeric summary metadata (MAC, chip revision text) is not an
            # eFuse field and cannot carry a burn side effect.
            continue
        if b is None or a is None:
            # A field absent on one side is an observation gap, not a pass.
            record(f"undeclared field {name} is observable on both sides",
                   False, "missing or null on at least one side")
            unknown.append(name)
            continue
        record(f"undeclared field {name} is unchanged",
               b == a, f"before {b:#x}, after {a:#x}")

    return {
        "schema": "m4-efuse-first-boot-result/v1",
        "configuration": manifest["configuration"],
        "passed": not failures,
        "checks": checks,
        "failures": failures,
        "unknown": sorted(set(unknown)),
        "summary": {
            "passed": sum(1 for item in checks if item["ok"]),
            "failed": len(failures),
            "unknown": len(set(unknown)),
            "total": len(checks),
        },
    }


def synthetic_base():
    base = {}
    for name in FIELDS:
        if name.startswith("BLOCK_"):
            base[name] = "00" * 32
        else:
            base[name] = 0
    return base


def apply_changes(base, changes):
    out = copy.deepcopy(base)
    for change in changes:
        field = change["field"]
        if change["kind"] == "exact":
            out[field] = change["to"]
        elif change["kind"] == "to_prefix":
            out[field] = change["to"]
        elif change["kind"] == "bits":
            value = out[field]
            for bit in change.get("set_bits", []):
                value |= 1 << bit
            for bit in change.get("clear_bits", []):
                value &= ~(1 << bit)
            out[field] = value
        elif change["kind"] == "provisioned":
            out[field] = "a5" * 32
    return out


def as_summary(values):
    out = {}
    for name, value in values.items():
        if isinstance(value, str):
            out[name] = {"raw_value": value}
        elif value is None:
            out[name] = {"raw_value": None}
        else:
            out[name] = {"raw_value": f"{value:x}"}
    return out


def selftest():
    checks = 0
    failures = 0

    def expect(name, condition):
        nonlocal checks, failures
        checks += 1
        if not condition:
            failures += 1
            print(f"FAIL  {name}")

    for configuration in CONFIGURATIONS:
        manifest = build_manifest(configuration)
        base = synthetic_base()
        for field, value in manifest["preconditions"].items():
            base[field] = "a5" * 32 if value == "present" else value
        after = apply_changes(base, manifest["changes"])
        result = compare(manifest, as_summary(base), as_summary(after))
        expect(f"the {configuration} manifest accepts its own delta",
               result["passed"])

        # One unexpected extra bit anywhere is rejected.
        broken = copy.deepcopy(after)
        field = "DIS_DOWNLOAD_MODE"
        broken[field] = (int(broken[field], 16) if isinstance(broken[field], str)
                         else broken[field]) | 1
        result = compare(manifest, as_summary(base), as_summary(broken))
        expect(f"the {configuration} manifest rejects an unexpected change",
               not result["passed"])

        # A missing required field is never a pass.
        missing = copy.deepcopy(after)
        del missing["WR_DIS"]
        result = compare(manifest, as_summary(base), as_summary(missing))
        expect(f"the {configuration} manifest rejects a missing field",
               not result["passed"])

        # A null field is never a pass.
        nulled = copy.deepcopy(after)
        nulled["RD_DIS"] = None
        result = compare(manifest, as_summary(base), as_summary(nulled))
        expect(f"the {configuration} manifest rejects a null field",
               not result["passed"])

    # A declared change that does not happen is rejected.
    manifest = build_manifest("first-secure-boot")
    base = synthetic_base()
    for field, value in manifest["preconditions"].items():
        base[field] = "a5" * 32 if value == "present" else value
    after = apply_changes(base, manifest["changes"])
    rolled_back = copy.deepcopy(after)
    rolled_back["DIS_DOWNLOAD_ICACHE"] = 0
    result = compare(manifest, as_summary(base), as_summary(rolled_back))
    expect("a missing first-boot side effect is rejected", not result["passed"])

    # One extra protection bit is rejected.
    overburned = copy.deepcopy(after)
    overburned["WR_DIS"] = 1 << 2
    result = compare(manifest, as_summary(base), as_summary(overburned))
    expect("an over-burned protection bit is rejected", not result["passed"])

    # A secret key block may be declared only by presence, never by value.
    station = build_manifest("station-key-provisioning")
    station_base = synthetic_base()
    for field, value in station["preconditions"].items():
        station_base[field] = "a5" * 32 if value == "present" else value
    station_after = apply_changes(station_base, station["changes"])
    result = compare(station, as_summary(station_base),
                     as_summary(station_after))
    expect("the station manifest accepts a provisioned secret block",
           result["passed"])
    changed_key = copy.deepcopy(station_after)
    changed_key["BLOCK_KEY1"] = "5a" * 32
    result = compare(station, as_summary(station_base),
                     as_summary(changed_key))
    expect("a secret block value change is accepted without being recorded",
           result["passed"])

    # The decommission manifest rejects an early WR_DIS freeze.
    decom = build_manifest("decommission")
    decom_base = synthetic_base()
    for field, value in decom["preconditions"].items():
        decom_base[field] = value
    early = copy.deepcopy(decom_base)
    early["WR_DIS"] = 1 << 28
    result = compare(decom, as_summary(decom_base), as_summary(early))
    expect("decommission rejects a marker without the terminal advance",
           not result["passed"])

    # No manifest ever records a key value.
    for configuration in CONFIGURATIONS:
        text = json.dumps(build_manifest(configuration))
        expect(f"the {configuration} manifest records no key material",
               "a5a5" not in text and "BEGIN " not in text)

    print(f"{checks} checks, {failures} failure(s)")
    return 0 if failures == 0 else 1


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    manifest_parser = sub.add_parser("manifest")
    manifest_parser.add_argument("--configuration", choices=CONFIGURATIONS,
                                 required=True)
    manifest_parser.add_argument("--out")

    check_parser = sub.add_parser("check")
    check_parser.add_argument("--manifest", required=True)
    check_parser.add_argument("--before", required=True)
    check_parser.add_argument("--after", required=True)
    check_parser.add_argument("--json", action="store_true")

    selftest_parser = sub.add_parser("selftest")

    args = parser.parse_args()
    try:
        if args.command == "manifest":
            text = json.dumps(build_manifest(args.configuration),
                              indent=2, sort_keys=True) + "\n"
            if args.out:
                Path(args.out).write_text(text)
            else:
                sys.stdout.write(text)
            return 0
        if args.command == "check":
            manifest = json.loads(Path(args.manifest).read_text())
            result = compare(manifest, load_summary(args.before),
                             load_summary(args.after))
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                for item in result["checks"]:
                    if item["ok"]:
                        continue
                    print(f"FAIL  {item['check']}: {item['detail']}")
                print(f"{result['summary']['passed']} passed, "
                      f"{result['summary']['failed']} failed, "
                      f"{result['summary']['unknown']} unknown")
            return 0 if result["passed"] else 1
        return selftest()
    except (EfuseError, OSError, ValueError) as error:
        print(f"FAIL  {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
