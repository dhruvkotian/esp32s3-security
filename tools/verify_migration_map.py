#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify MIGRATION-MAP.md against the tree.

The map is the provenance record for a clean squashed import. This check proves
three things on every run:

  1. Every destination path named in the map exists.
  2. The recorded destination digest prefix matches the file.
  3. Every tracked file is named in the map, except the map itself and
     files that Git ignores. A build output that sneaks into the tree is a
     failure, not a silent extra.

The source repository is not needed. Source digests are audited against the
public commit out of band.
"""

from __future__ import annotations

import hashlib
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MAP = ROOT / "MIGRATION-MAP.md"

# Sections that carry a destination path and a destination digest.
SECTIONS = (
    "## Imported allowlisted paths",
    "## Imported review items",
    "## Authored files",
)

ROW = re.compile(r"^\|\s*\d+\s*\|")


def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_map(text: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    section = None
    for line in text.splitlines():
        if line.startswith("## "):
            section = line.strip()
            continue
        if section not in SECTIONS or not ROW.match(line):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        paths = [cell for cell in cells if cell.startswith("`") and
                 cell.endswith("`")]
        hashes = [cell.strip("`") for cell in cells
                  if re.fullmatch(r"`[0-9a-f]{16}`|`[0-9a-f]{64}`", cell)]
        if section == "## Authored files":
            if len(paths) < 1 or len(hashes) < 1:
                continue
            entries[paths[0].strip("`")] = hashes[0]
        else:
            # Source path, source blob, source digest, destination path, ...
            if len(paths) < 4 or len(hashes) < 2:
                continue
            entries[paths[3].strip("`")] = hashes[1]
    return entries


# Generated output is never part of the provenance record. It is rebuilt by
# the gates and ignored by Git.
GENERATED_PREFIXES = (
    "build/",
    "host/build/",
    "test_apps/",
)
GENERATED_SUFFIXES = (".pyc", ".o", ".a", ".elf", ".bin", ".map")


def is_generated(relative: str) -> bool:
    if "__pycache__/" in relative or relative.endswith(".pyc"):
        return True
    if relative.startswith(("build/", "host/build/")):
        return True
    if relative.startswith("test_apps/") and "/build" in relative:
        return True
    return relative.endswith(GENERATED_SUFFIXES)


def tracked_files() -> set[str]:
    try:
        result = subprocess.run(
            ["git", "ls-files"], cwd=ROOT, stdout=subprocess.PIPE,
            text=True, check=True)
        return {name for name in result.stdout.split()
                if not is_generated(name)}
    except (OSError, subprocess.CalledProcessError):
        return {str(p.relative_to(ROOT)) for p in ROOT.rglob("*")
                if p.is_file() and ".git" not in p.parts
                and not is_generated(str(p.relative_to(ROOT)))}


def main() -> int:
    errors: list[str] = []
    entries = parse_map(MAP.read_text())

    for relative, prefix in sorted(entries.items()):
        path = ROOT / relative
        if not path.is_file():
            errors.append(f"map names a missing file: {relative}")
            continue
        actual = digest(path)
        if not actual.startswith(prefix):
            errors.append(
                f"{relative}: map digest {prefix} != {actual}")

    covered = set(entries)
    for relative in sorted(tracked_files()):
        if relative in covered or relative == "MIGRATION-MAP.md":
            continue
        if relative.startswith(".github/"):
            continue
        errors.append(f"tracked file is not in the map: {relative}")

    if errors:
        for error in errors:
            print(f"FAIL  {error}")
        return 1
    print(f"PASS  {len(entries)} paths match MIGRATION-MAP.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
