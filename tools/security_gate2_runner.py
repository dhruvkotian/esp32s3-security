#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Security-owned Gate 2 evidence runner.

Runs the device-security half of Gate 2: software HMAC, D_UNWRAP, RSA software
profile, device identity, provisioning state and generation records, and raw
SECURE_VERSION. The package-authentication ordering test (HQ-2.4) stays in the
optional consumer integration test, together with the secure loader.

This wrapper selects the security profile. The shared runner holds the checks.
"""

from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from m4_gate2_runner import main  # noqa: E402

if __name__ == "__main__":
    argv = sys.argv[1:]
    if "--profile" not in argv:
        argv = ["--profile", "security", *argv]
    sys.exit(main(argv))
