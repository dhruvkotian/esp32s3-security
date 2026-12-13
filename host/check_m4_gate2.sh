#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# M4-I3 Gate 2 evidence gate, security half.
#
# Gate 2 is split between the two repositories.
#
#   Security owns HQ-2.1, HQ-2.2, HQ-2.3, HQ-2.5, HQ-2.6 and HQ-2.7: device
#   identity, challenge verification, provisioning records, generation vectors
#   and trust state.
#
#   Runtime owns HQ-2.4 and the secure loader: package authentication, model
#   package verification, secure loader execution and model integrity.
#
# This entry point therefore runs the security profile only. The full
# seven-test record and the HQ-2.4 ordering evidence are validated in the
# runtime repository by `host/check_secure_loader_evidence.sh`. The two record
# sets are never combined here, because a combined run would need both trees at
# once and the repositories must stay independently buildable.
#
# This gate is host-only. It must not open a serial device or touch an eFuse.
#
# Run from host/: ./check_m4_gate2.sh

set -u

HERE=$(cd "$(dirname "$0")" && pwd)

printf 'NOTE  security Gate 2 profile: HQ-2.1, HQ-2.2, HQ-2.3, HQ-2.5, HQ-2.6, HQ-2.7\n'
printf 'NOTE  HQ-2.4 and the secure loader are validated in the runtime repository\n'

exec sh "$HERE/check_security_gate2.sh"
