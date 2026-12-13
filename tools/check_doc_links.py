#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check relative links in the tracked Markdown documents.

Every relative link target must exist in this repository, so no document points
at a path that is not shipped. Fenced code blocks and inline code spans are
ignored, because they carry examples rather than links.

One exception is allowed. The archived revision 1 of the provisioning design is
byte-pinned by `host/check_m4_docs.sh` and is preserved without edits. Its
reference list still names five background documents that are not part of this
repository. Those pairs are listed explicitly below and reported. An entry that
no longer matches a link is a failure, so the exception cannot outlive the text
it covers.

The check is host-only. It reads tracked files and opens no device.

Run from the repository root or from `host/`.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

ANCHOR = re.compile(r"^#")
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
INLINE = re.compile(r"`+[^`\n]*`+")
FENCE = "```"

# Revision 1 of the design record is archived and frozen. These five targets
# are background documents that are not shipped in this repository.
PINNED_DOC = "docs/archive/M4-PROVISIONING-v1.md"
RUNTIME_DOCS = (
    "SECURITY-THREAT-MODEL.md",
    "MODEL-PACKAGE-FORMAT.md",
    "CONFIDENTIAL-LOADER.md",
    "ENCRYPTED-MOE.md",
    "PERFORMANCE-ATTRIBUTION.md",
)
ALLOWED = {
    (PINNED_DOC, target): "the archived revision 1 is byte-pinned; the target "
    "is background material and is not shipped here"
    for target in RUNTIME_DOCS
}


def tracked_documents() -> list[pathlib.Path]:
    result = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z", "--", "*.md"],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise SystemExit("git ls-files failed; run this check inside the repository")
    return sorted(
        ROOT / name.decode("utf-8")
        for name in result.stdout.split(b"\0")
        if name
    )


def strip_code(text: str) -> str:
    kept: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith(FENCE):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        kept.append(INLINE.sub("", line))
    return "\n".join(kept)


def relative_target(raw: str) -> str | None:
    target = raw.strip()
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1]
    target = target.split("#", 1)[0]
    if not target:
        return None
    if ANCHOR.match(raw) or target.startswith("/"):
        return None
    if SCHEME.match(target):
        return None
    return target


def main() -> int:
    failures = 0
    checked = 0
    seen_allowlisted: set[tuple[str, str]] = set()

    def fail(message: str) -> None:
        nonlocal failures
        failures += 1
        print(f"FAIL  {message}")

    documents = tracked_documents()
    print(f"PASS  scanned {len(documents)} tracked Markdown documents")

    for document in documents:
        rel = document.relative_to(ROOT).as_posix()
        text = strip_code(document.read_text(encoding="utf-8", errors="replace"))
        for match in LINK.finditer(text):
            target = relative_target(match.group(1))
            if target is None:
                continue
            checked += 1
            if (rel, target) in ALLOWED:
                seen_allowlisted.add((rel, target))
                continue
            resolved = (document.parent / target).resolve()
            try:
                resolved.relative_to(ROOT)
            except ValueError:
                fail(f"{rel}: relative target {target} escapes the repository")
                continue
            if not resolved.exists():
                fail(f"{rel}: relative target {target} does not exist")

    if failures == 0:
        print(f"PASS  every relative link target resolves ({checked} links)")

    stale = sorted(set(ALLOWED) - seen_allowlisted)
    for rel, target in stale:
        fail(f"{rel}: allowlist entry for {target} no longer matches a link")
    if not stale:
        print(
            "PASS  the pinned revision-1 references match the allowlist "
            f"({len(seen_allowlisted)} entries)"
        )

    if failures:
        print("\ndocumentation link check FAIL")
        return 1
    print("\ndocumentation link check PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
