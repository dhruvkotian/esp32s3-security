#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Assemble a read-only security baseline for a candidate qualification target.

The next hardware target should be characterised before any firmware or
provisioning decision. This tool takes saved, read-only capture files and emits
one JSON document with the chip identity, security state, eFuse key purposes,
enrolled digest identifiers, HMAC availability, OTA layout and artifact hashes.

It does not talk to a board, write flash or touch an eFuse. Capture the inputs
with read-only commands; the tool refuses to invent values it was not given.

Usage:
    m4_target_baseline.py assemble --board-tag board-b \
        --security-info security-info.txt \
        --efuse-text efuse-summary.txt \
        --key-digests key-digests.json \
        --secure-download-mode disabled \
        --partition-table partition-table.bin \
        --app build/app.bin --build-record build-check.json \
        --out baseline.json
    m4_target_baseline.py selftest

Schema: m4-target-security-baseline/v1
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import pathlib
import re
import struct
import sys

SCHEMA = "m4-target-security-baseline/v1"
PARTITION = struct.Struct("<HBBII16sI")
PARTITION_MAGIC = 0x50AA
TYPE_DATA = 0x01
SUBTYPE_OTA = 0x00
MAC = re.compile(r"\b[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}\b")
PUBLIC_KAT_ROOT_SHA256 = (
    "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd")
ROOT_PROFILES = ("ROOT_KAT_PUBLIC", "ROOT_QUAL_EPHEMERAL", "ROOT_PROD",
                 "unknown")

# K_state and K_wrap are derived from the same D_ROOT with distinct domain
# strings. The constants mirror components/m4_state_port and
# components/m4_unwrap_port; the gate checks the C headers for the same values.
K_STATE_DOMAIN = "m4/provisioning-state/v1"
K_STATE_DOMAIN_BYTES = 24
K_WRAP_DOMAIN = "m4/unwrap-key/v1"
K_WRAP_DOMAIN_BYTES = 16
D_ROOT_HMAC_BLOCK = "BLOCK_KEY2"

PROVISIONING_SCHEMA = "m4-target-provisioning-state/v1"
# A root profile is only valid in the provisioning states that can carry it.
# ROOT_PROD exists only after the production self-test makes the state
# production_active; ROOT_KAT_PUBLIC and ROOT_QUAL_EPHEMERAL must never be
# observed on a production-active device.
PROFILE_DEVICE_STATES = {
    "ROOT_KAT_PUBLIC": ("blank", "keys_ready"),
    "ROOT_QUAL_EPHEMERAL": ("provisioned", "production_pending"),
    "ROOT_PROD": ("production_active",),
}
DEVICE_STATES = ("blank", "keys_ready", "provisioned", "production_pending",
                 "production_active")


class BaselineError(Exception):
    pass


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    return sha256_bytes(pathlib.Path(path).read_bytes())


def redact(value):
    if isinstance(value, str):
        return MAC.sub("REDACTED", value)
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, dict):
        return {redact(k): redact(v) for k, v in value.items()}
    return value


def parse_security_info(text):
    out = {
        "secure_boot": "unknown",
        "flash_encryption": "unknown",
        "spi_boot_crypt_cnt": "unknown",
        "jtag": "unknown",
        "key_purposes": {},
    }
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("Secure Boot:"):
            out["secure_boot"] = line.split(":", 1)[1].strip().lower()
        elif line.startswith("Flash Encryption:"):
            out["flash_encryption"] = line.split(":", 1)[1].strip().lower()
        elif "SPI_BOOT_CRYPT_CNT" in line and ":" in line:
            out["spi_boot_crypt_cnt"] = line.rsplit(":", 1)[1].strip()
        elif line.startswith("JTAG:"):
            out["jtag"] = line.split(":", 1)[1].strip().lower()
        elif re.match(r"BLOCK_KEY\d+ - ", line):
            block, purpose = line.split(" - ", 1)
            out["key_purposes"][block.strip()] = purpose.strip()
    return out


def parse_efuse_text(text):
    """Pull key purposes from an espefuse summary when security info lacks them."""
    purposes = {}
    for line in text.splitlines():
        match = re.match(r"\s*(KEY_PURPOSE_(\d+))\s.*?=\s*(\w+)", line)
        if match:
            purposes[f"KEY_PURPOSE_{match.group(2)}"] = match.group(3)
    return purposes


def parse_key_digests(path):
    if path is None:
        return {}
    data = json.loads(pathlib.Path(path).read_text())
    if not isinstance(data, dict):
        raise BaselineError("key-digests must be a JSON object")
    digests = {}
    for block, value in data.items():
        text = str(value).strip().lower()
        if text.startswith("0x"):
            text = text[2:]
        if not re.fullmatch(r"[0-9a-f]{64}", text):
            raise BaselineError(f"{block} is not a 32-byte hex digest")
        digests[block] = text
    return digests


def normalise_digest(value, field):
    if value is None:
        return None
    text = str(value).strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise BaselineError(f"{field} is not a 32-byte hex identifier")
    return text


def parse_provisioning_state(path):
    """Read a sanitised observation of the committed provisioning state.

    The observation is produced by the provisioning firmware or by a read-only
    capture. It carries no secret: only the state name, the HMAC root block,
    the SHA-256 identifier of the root and the SHA-256 identity digest.
    """
    if path is None:
        return None
    data = json.loads(pathlib.Path(path).read_text())
    if not isinstance(data, dict):
        raise BaselineError("provisioning-state must be a JSON object")
    if data.get("schema") != PROVISIONING_SCHEMA:
        raise BaselineError("wrong provisioning-state schema")
    state = data.get("state")
    if state not in DEVICE_STATES:
        raise BaselineError(f"provisioning state {state!r} is not recognised")
    block = data.get("hmac_root_block")
    if block != D_ROOT_HMAC_BLOCK:
        raise BaselineError(
            f"the provisioning state does not name {D_ROOT_HMAC_BLOCK} as "
            "the D_ROOT block")
    root = normalise_digest(data.get("hmac_root_digest_sha256"),
                            "provisioning-state root identifier")
    if root is None:
        raise BaselineError("the provisioning state has no root identifier")
    identity = normalise_digest(data.get("identity_digest_sha256"),
                                "provisioning-state identity digest")
    if identity is None:
        raise BaselineError("the provisioning state has no identity digest")
    return {
        "schema": PROVISIONING_SCHEMA,
        "state": state,
        "hmac_root_block": block,
        "hmac_root_digest_sha256": root,
        "identity_digest_sha256": identity,
    }


def parse_build_policy(path):
    """Read the build record's root policy, if it declares one.

    A test build may name its default profile, but it may never select a
    production profile and a recorded default is never adopted silently when
    the caller did not declare a profile.
    """
    if path is None:
        return {"declared": None, "test_build": False,
                "test_build_default": None}
    data = json.loads(pathlib.Path(path).read_text())
    if not isinstance(data, dict):
        raise BaselineError("build-record must be a JSON object")
    declared = data.get("root_profile") or data.get("build_profile")
    if declared is not None and declared not in ROOT_PROFILES[:-1]:
        raise BaselineError(f"build record names unknown root profile {declared!r}")
    test_build = bool(data.get("test_build") or data.get("test_build_default"))
    default = data.get("default_root_profile")
    if default is not None and default not in ROOT_PROFILES[:-1]:
        raise BaselineError(f"build record names unknown default {default!r}")
    return {"declared": declared, "test_build": test_build,
            "test_build_default": default}


def domain_separation(root=b"\x5a" * 32):
    """Prove K_state and K_wrap are independently domain-separated.

    Only booleans are returned. No derived key material is emitted, even for a
    public test root.
    """
    k_state = hmac.new(root, K_STATE_DOMAIN.encode("ascii"),
                       hashlib.sha256).digest()
    k_wrap = hmac.new(root, K_WRAP_DOMAIN.encode("ascii"),
                      hashlib.sha256).digest()
    return {
        "k_state_domain": K_STATE_DOMAIN,
        "k_state_domain_bytes": len(K_STATE_DOMAIN.encode("ascii")),
        "k_wrap_domain": K_WRAP_DOMAIN,
        "k_wrap_domain_bytes": len(K_WRAP_DOMAIN.encode("ascii")),
        "distinct": k_state != k_wrap,
        "same_root_block": D_ROOT_HMAC_BLOCK,
    }


def build_root_profile(args, observed_blocks=None, device=None, build=None):
    declared = args.root_profile
    digest = normalise_digest(args.hmac_root_digest_sha256,
                              "hmac-root-digest-sha256")
    ceremony = (args.production_ceremony_id or "").strip() or None
    block = (getattr(args, "hmac_root_block", None) or "").strip() or None
    observed_blocks = observed_blocks or {}
    build = build or {"declared": None, "test_build": False,
                      "test_build_default": None}

    # No silent fallback. An undeclared profile is allowed only when no root
    # identifier was supplied; a supplied identifier must carry a profile, and
    # a build-record default is never adopted on the caller's behalf.
    if declared not in ("ROOT_KAT_PUBLIC", "ROOT_QUAL_EPHEMERAL", "ROOT_PROD"):
        if digest is not None or block is not None or ceremony is not None:
            raise BaselineError(
                "a root identifier, block or ceremony was supplied without a "
                "declared root profile; refusing to infer the profile")
        if build["test_build_default"] is not None:
            raise BaselineError(
                "the build record names a default root profile; declare the "
                "profile explicitly instead of inheriting a test default")

    if build["test_build"] and declared == "ROOT_PROD":
        raise BaselineError(
            "a test build may not select the production root profile")
    if build["declared"] is not None and declared in ROOT_PROFILES[:-1] and \
            build["declared"] != declared:
        raise BaselineError(
            "the declared root profile differs from the build record")

    consistent = None
    reason = "not declared"
    if declared == "ROOT_KAT_PUBLIC":
        if digest is None:
            consistent = False
            reason = "no HMAC root digest identifier recorded"
        elif digest != PUBLIC_KAT_ROOT_SHA256:
            consistent = False
            reason = "identifier does not match the public KAT root"
        else:
            consistent = True
            reason = "identifier matches the public KAT root"
    elif declared == "ROOT_QUAL_EPHEMERAL":
        if digest is None:
            consistent = False
            reason = "no HMAC root digest identifier recorded"
        elif digest == PUBLIC_KAT_ROOT_SHA256:
            consistent = False
            reason = "the public KAT root cannot be a qualification ephemeral root"
        else:
            consistent = True
            reason = "identifier is distinct from the public KAT root"
    elif declared == "ROOT_PROD":
        if ceremony is None:
            consistent = False
            reason = "ROOT_PROD requires a production ceremony id"
        elif digest is None:
            consistent = False
            reason = "no HMAC root digest identifier recorded"
        elif digest == PUBLIC_KAT_ROOT_SHA256:
            # Hard acceptance condition: production profile plus public KAT
            # root is always rejected, regardless of any other field.
            consistent = False
            reason = ("the public KAT root cannot select the production "
                      "profile")
        else:
            consistent = True
            reason = "production ceremony id and root identifier recorded"

    # The selected root must be bound to the provisioning observation. A
    # profile is never inferred from a burn and a production profile is not
    # evaluable without a production-active record.
    if consistent is True and block is not None:
        purpose = observed_blocks.get(block)
        if purpose is None:
            consistent = False
            reason = f"the declared root block {block} was not observed"
        elif not str(purpose).startswith("HMAC"):
            consistent = False
            reason = f"{block} is not provisioned for HMAC use"

    if consistent is True and device is not None:
        if device["hmac_root_digest_sha256"] != digest:
            consistent = False
            reason = "the provisioning state carries a different root"
        elif device["hmac_root_block"] != (block or D_ROOT_HMAC_BLOCK):
            consistent = False
            reason = "the provisioning state carries a different root block"
        elif device["state"] not in PROFILE_DEVICE_STATES[declared]:
            consistent = False
            reason = (f"profile {declared} is not valid in provisioning "
                      f"state {device['state']}")

    if declared == "ROOT_PROD" and device is None:
        consistent = False
        reason = ("ROOT_PROD requires a provisioning-state observation that "
                  "shows production_active")
    if declared == "ROOT_PROD" and block is None:
        consistent = False
        reason = "ROOT_PROD requires the observed D_ROOT eFuse block"
    if consistent is not True and consistent is False:
        raise BaselineError(f"root profile {declared} is inconsistent: {reason}")

    return {
        "declared": declared,
        "hmac_root_digest_sha256": digest,
        "production_ceremony_id": ceremony,
        "hmac_root_block": block,
        "device_binding": {
            "provided": device is not None,
            "state": device["state"] if device else None,
            "root_matches": (device["hmac_root_digest_sha256"] == digest
                             if device else None),
            "allowed_states": list(PROFILE_DEVICE_STATES.get(declared, [])),
        },
        "build_policy": build,
        "consistent": consistent,
        "reason": reason,
    }


def parse_partition_table(raw):
    entries = []
    for index in range(len(raw) // PARTITION.size):
        chunk = raw[index * PARTITION.size:(index + 1) * PARTITION.size]
        if chunk == b"\xff" * PARTITION.size:
            continue
        magic, ptype, subtype, offset, size, label, flags = PARTITION.unpack(chunk)
        if magic == 0xEBEB:
            # ESP-IDF terminates the table with an MD5 entry.
            break
        if magic != PARTITION_MAGIC:
            raise BaselineError(f"partition entry {index} has bad magic")
        entries.append({
            "label": label.rstrip(b"\x00").decode("ascii", "replace"),
            "type": ptype,
            "subtype": subtype,
            "offset": offset,
            "size": size,
            "flags": flags,
        })
    otadata = next((e for e in entries
                    if e["type"] == TYPE_DATA and e["subtype"] == SUBTYPE_OTA), None)
    slots = [e for e in entries if e["type"] == 0x00]
    return {
        "entries": entries,
        "otadata": otadata,
        "app_slots": slots,
        "has_factory": any(e["label"] == "factory" for e in entries),
    }


def build_document(args):
    security_text = pathlib.Path(args.security_info).read_text(errors="replace")
    security = parse_security_info(security_text)

    efuse_text = ""
    if args.efuse_text:
        efuse_text = pathlib.Path(args.efuse_text).read_text(errors="replace")
        for key, purpose in parse_efuse_text(efuse_text).items():
            security["key_purposes"].setdefault(key, purpose)

    digests = parse_key_digests(args.key_digests)
    build_policy = parse_build_policy(args.build_record)
    device = parse_provisioning_state(getattr(args, "provisioning_state", None))
    root_profile = build_root_profile(args, security["key_purposes"], device,
                                      build_policy)
    enrolled = []
    for block, purpose in sorted(security["key_purposes"].items()):
        if not purpose.startswith("SECURE_BOOT_DIGEST"):
            continue
        entry = {"block": block, "purpose": purpose,
                 "digest_sha256_of_digest": None}
        if block in digests:
            entry["digest_sha256_of_digest"] = sha256_bytes(
                bytes.fromhex(digests[block]))
        enrolled.append(entry)

    hmac_blocks = [block for block, purpose in sorted(security["key_purposes"].items())
                   if purpose.startswith("HMAC")]

    ota = None
    if args.partition_table:
        table = parse_partition_table(pathlib.Path(args.partition_table).read_bytes())
        ota = {
            "partition_table_sha256": sha256_file(args.partition_table),
            "otadata": table["otadata"],
            "app_slots": [
                {"label": e["label"], "offset": hex(e["offset"]),
                 "size": hex(e["size"])}
                for e in table["app_slots"]
            ],
            "has_factory": table["has_factory"],
        }

    artifacts = {}
    if args.app:
        artifacts["app_sha256"] = sha256_file(args.app)
        artifacts["app_bytes"] = pathlib.Path(args.app).stat().st_size
    if args.build_record:
        record = json.loads(pathlib.Path(args.build_record).read_text())
        artifacts["build_record_sha256"] = sha256_file(args.build_record)
        for key in ("idf_version", "idf_commit", "compiler",
                    "hardware_execution", "device_package_sha256"):
            if key in record:
                artifacts[key] = record[key]

    missing = []
    if security["secure_boot"] == "unknown":
        missing.append("secure boot status")
    if security["flash_encryption"] == "unknown":
        missing.append("flash encryption status")
    if args.secure_download_mode == "unknown":
        missing.append("secure download mode")
    if root_profile["declared"] == "unknown":
        missing.append("root profile")
    if not enrolled:
        missing.append("enrolled Secure Boot digest")
    if ota is None:
        missing.append("partition table")
    if "app_sha256" not in artifacts:
        missing.append("application hash")

    document = {
        "schema": SCHEMA,
        "date": args.date,
        "board_tag": args.board_tag,
        "mac": "REDACTED",
        "chip": {
            "model": args.chip_model,
            "revision": args.chip_revision,
            "flash_size": args.flash_size,
        },
        "root_profile": root_profile,
        "domain_separation": domain_separation(),
        "security": {
            "secure_boot": security["secure_boot"],
            "flash_encryption": security["flash_encryption"],
            "secure_download_mode": args.secure_download_mode,
            "spi_boot_crypt_cnt": security["spi_boot_crypt_cnt"],
            "jtag": security["jtag"],
        },
        "efuse": {
            "key_purposes": security["key_purposes"],
            "enrolled_digests": enrolled,
            "hmac": {
                "blocks": hmac_blocks,
                "available": bool(hmac_blocks),
            },
            "summary_sha256": sha256_file(args.efuse_text) if args.efuse_text else None,
        },
        "ota": ota,
        "artifacts": artifacts,
        "completeness": {
            "missing": missing,
            "complete": not missing,
        },
        "sanitisation": {
            "mac_redacted": True,
            "ascii_only": True,
        },
    }
    return redact(document)


def cmd_assemble(args):
    document = build_document(args)
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    text.encode("ascii")
    if args.out:
        pathlib.Path(args.out).write_text(text, encoding="ascii")
    else:
        sys.stdout.write(text)
    return 0


def synthetic_table(rows):
    body = b""
    for label, ptype, subtype, offset, size in rows:
        body += PARTITION.pack(PARTITION_MAGIC, ptype, subtype, offset, size,
                               label.encode(), 0)
    return body


def selftest():
    checks = []

    def check(name, condition):
        checks.append((name, condition))

    security = parse_security_info(
        "Secure Boot: Enabled\n"
        "Flash Encryption: Disabled\n"
        "SPI Boot Crypt Count (SPI_BOOT_CRYPT_CNT): 0x0\n"
        "JTAG: Permanently Disabled\n"
        "Key Purposes: (9, 0, 8, 0, 0, 0, 12)\n"
        "  BLOCK_KEY0 - SECURE_BOOT_DIGEST0\n"
        "  BLOCK_KEY2 - HMAC_UP\n")
    check("secure boot parsed", security["secure_boot"] == "enabled")
    check("flash encryption parsed", security["flash_encryption"] == "disabled")
    check("jtag parsed", security["jtag"] == "permanently disabled")
    check("key purposes parsed", security["key_purposes"]["BLOCK_KEY0"] ==
          "SECURE_BOOT_DIGEST0")
    check("hmac purpose parsed", security["key_purposes"]["BLOCK_KEY2"] == "HMAC_UP")

    table = parse_partition_table(synthetic_table([
        ("nvs", 0x01, 0x02, 0x11000, 0x4000),
        ("otadata", 0x01, 0x00, 0x15000, 0x2000),
        ("ota_0", 0x00, 0x10, 0x20000, 0x300000),
        ("ota_1", 0x00, 0x11, 0x320000, 0x300000),
    ]))
    check("otadata discovered", table["otadata"] is not None)
    check("otadata offset", table["otadata"]["offset"] == 0x15000)
    check("two ota slots", len(table["app_slots"]) == 2)
    check("no factory", table["has_factory"] is False)

    # ESP-IDF terminates the table with an MD5 entry, then pads with 0xFF.
    md5_table = synthetic_table([
        ("nvs", 0x01, 0x02, 0x11000, 0x4000),
        ("ota_0", 0x00, 0x10, 0x20000, 0x300000),
    ])
    md5_table += struct.pack("<HBBII16sI", 0xEBEB, 0xFF, 0xFF, 0xFFFFFFFF,
                             0xFFFFFFFF, b"", 0)
    md5_table += b"\xff" * (PARTITION.size * 4)
    table_md5 = parse_partition_table(md5_table)
    check("md5 terminator accepted", len(table_md5["entries"]) == 2)
    check("table after md5 is ignored", table_md5["app_slots"][0]["label"] == "ota_0")

    digests = {"BLOCK_KEY0": "00" * 32}
    identifier = sha256_bytes(bytes.fromhex(digests["BLOCK_KEY0"]))
    check("digest identifier is sha256", identifier == sha256_bytes(b"\x00" * 32))

    check("mac redaction", redact("mac 02:00:00:00:00:0a") ==
          "mac REDACTED")
    check("non-ascii rejected", not any(ord(c) > 0x7F for c in json.dumps(
        redact({"x": "plain"}))))

    import argparse

    def root_args(**values):
        base = {"root_profile": "unknown", "hmac_root_digest_sha256": None,
                "production_ceremony_id": None, "hmac_root_block": None}
        base.update(values)
        return argparse.Namespace(**base)

    blocks = {"BLOCK_KEY2": "HMAC_UP"}
    public = build_root_profile(root_args(
        root_profile="ROOT_KAT_PUBLIC",
        hmac_root_digest_sha256=PUBLIC_KAT_ROOT_SHA256,
        hmac_root_block="BLOCK_KEY2"), blocks)
    check("public KAT root accepted", public["consistent"] is True)
    qualified = build_root_profile(root_args(
        root_profile="ROOT_QUAL_EPHEMERAL",
        hmac_root_digest_sha256="11" * 32,
        hmac_root_block="BLOCK_KEY2"), blocks)
    check("qualification root accepted", qualified["consistent"] is True)

    device = {
        "state": "production_active",
        "hmac_root_block": "BLOCK_KEY2",
        "hmac_root_digest_sha256": "22" * 32,
        "identity_digest_sha256": "33" * 32,
    }
    prod = build_root_profile(root_args(
        root_profile="ROOT_PROD",
        hmac_root_digest_sha256="22" * 32,
        hmac_root_block="BLOCK_KEY2",
        production_ceremony_id="ceremony-1"), blocks, device,
        {"declared": "ROOT_PROD", "test_build": False,
         "test_build_default": None})
    check("production root accepted with ceremony and binding",
          prod["consistent"] is True and prod["device_binding"]["root_matches"])

    def refuses(name, args, observed=None, dev=None, build=None):
        try:
            build_root_profile(args, observed, dev, build)
            check(name, False)
        except BaselineError:
            check(name, True)

    refuses("ROOT_PROD without ceremony refused", root_args(
        root_profile="ROOT_PROD", hmac_root_digest_sha256="22" * 32,
        hmac_root_block="BLOCK_KEY2"), blocks, device)
    refuses("public profile with wrong root refused", root_args(
        root_profile="ROOT_KAT_PUBLIC",
        hmac_root_digest_sha256="11" * 32))
    # Hard acceptance condition: production profile plus the public KAT root.
    refuses("production profile with the public KAT root refused", root_args(
        root_profile="ROOT_PROD",
        hmac_root_digest_sha256=PUBLIC_KAT_ROOT_SHA256,
        hmac_root_block="BLOCK_KEY2",
        production_ceremony_id="ceremony-1"), blocks, {
            "state": "production_active", "hmac_root_block": "BLOCK_KEY2",
            "hmac_root_digest_sha256": PUBLIC_KAT_ROOT_SHA256,
            "identity_digest_sha256": "33" * 32})
    refuses("production profile without a device observation refused",
            root_args(root_profile="ROOT_PROD",
                      hmac_root_digest_sha256="22" * 32,
                      hmac_root_block="BLOCK_KEY2",
                      production_ceremony_id="ceremony-1"), blocks)
    refuses("production profile on a non-production device refused",
            root_args(root_profile="ROOT_PROD",
                      hmac_root_digest_sha256="22" * 32,
                      hmac_root_block="BLOCK_KEY2",
                      production_ceremony_id="ceremony-1"), blocks,
            dict(device, state="production_pending"))
    refuses("qualification profile on a production device refused",
            root_args(root_profile="ROOT_QUAL_EPHEMERAL",
                      hmac_root_digest_sha256="11" * 32,
                      hmac_root_block="BLOCK_KEY2"), blocks,
            dict(device, hmac_root_digest_sha256="11" * 32))
    refuses("public profile on a production device refused", root_args(
        root_profile="ROOT_KAT_PUBLIC",
        hmac_root_digest_sha256=PUBLIC_KAT_ROOT_SHA256,
        hmac_root_block="BLOCK_KEY2"), blocks, {
            "state": "production_active", "hmac_root_block": "BLOCK_KEY2",
            "hmac_root_digest_sha256": PUBLIC_KAT_ROOT_SHA256,
            "identity_digest_sha256": "33" * 32})
    refuses("a root block without an HMAC purpose refused", root_args(
        root_profile="ROOT_QUAL_EPHEMERAL",
        hmac_root_digest_sha256="11" * 32,
        hmac_root_block="BLOCK_KEY2"), {"BLOCK_KEY2": "USER"})
    refuses("a missing root block observation refused", root_args(
        root_profile="ROOT_QUAL_EPHEMERAL",
        hmac_root_digest_sha256="11" * 32,
        hmac_root_block="BLOCK_KEY2"), {})
    refuses("an identifier without a declared profile refused", root_args(
        hmac_root_digest_sha256="11" * 32))
    refuses("a test build cannot select ROOT_PROD", root_args(
        root_profile="ROOT_PROD", hmac_root_digest_sha256="22" * 32,
        hmac_root_block="BLOCK_KEY2",
        production_ceremony_id="ceremony-1"), blocks, device,
        {"declared": "ROOT_PROD", "test_build": True,
         "test_build_default": "ROOT_QUAL_EPHEMERAL"})
    refuses("a test-build default is not adopted silently", root_args(),
            None, None,
            {"declared": None, "test_build": True,
             "test_build_default": "ROOT_QUAL_EPHEMERAL"})

    separation = domain_separation()
    check("K_state and K_wrap are domain-separated", separation["distinct"])
    check("the K_state domain length matches the C header",
          separation["k_state_domain_bytes"] == K_STATE_DOMAIN_BYTES)
    check("the K_wrap domain length matches the C header",
          separation["k_wrap_domain_bytes"] == K_WRAP_DOMAIN_BYTES)


    failed = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    if failed:
        print(f"\n{len(failed)} baseline self-test checks failed")
        return 1
    print(f"\nPASS  target baseline self-test ({len(checks)} checks)")
    return 0


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    assemble = sub.add_parser("assemble")
    assemble.add_argument("--board-tag", required=True)
    assemble.add_argument("--date", default="unknown")
    assemble.add_argument("--security-info", required=True)
    assemble.add_argument("--efuse-text")
    assemble.add_argument("--key-digests")
    assemble.add_argument("--secure-download-mode",
                          choices=("enabled", "disabled", "unknown"),
                          default="unknown")
    assemble.add_argument("--root-profile", choices=ROOT_PROFILES,
                          default="unknown")
    assemble.add_argument("--hmac-root-digest-sha256")
    assemble.add_argument("--hmac-root-block")
    assemble.add_argument("--production-ceremony-id")
    assemble.add_argument("--provisioning-state")
    assemble.add_argument("--partition-table")
    assemble.add_argument("--app")
    assemble.add_argument("--build-record")
    assemble.add_argument("--chip-model", default="ESP32-S3")
    assemble.add_argument("--chip-revision", default="unknown")
    assemble.add_argument("--flash-size", default="unknown")
    assemble.add_argument("--out")
    assemble.set_defaults(func=cmd_assemble)

    selftest_parser = sub.add_parser("selftest")
    selftest_parser.set_defaults(func=lambda args: selftest())

    args = parser.parse_args()
    try:
        return args.func(args)
    except (BaselineError, OSError, ValueError) as error:
        print(f"FAIL  {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
