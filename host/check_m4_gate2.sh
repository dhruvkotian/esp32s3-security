#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# M4-I3 Gate 2 evidence gate, standalone security profile.
#
# Gate 2 has a standalone core and an optional consumer integration test.
#
#   This repository owns HQ-2.1, HQ-2.2, HQ-2.3, HQ-2.5, HQ-2.6 and HQ-2.7:
#   device identity, challenge verification, provisioning records, generation
#   vectors and trust state.
#
#   The consumer owns HQ-2.4 and the secure loader: package authentication,
#   model package verification, secure loader execution and model integrity.
#
# This entry point therefore runs the security profile only. HQ-2.4 ordering
# evidence is validated by a consumer that opts into the integration test. The
# two record sets are never combined here, so this repository builds and tests
# without an external checkout.
#
# This gate is host-only. It must not open a serial device or touch an eFuse.
#
# Run from host/: ./check_m4_gate2.sh

set -u

HERE=$(cd "$(dirname "$0")" && pwd)

printf 'NOTE  security Gate 2 profile: HQ-2.1, HQ-2.2, HQ-2.3, HQ-2.5, HQ-2.6, HQ-2.7\n'
printf 'NOTE  HQ-2.4 and the secure loader are an optional consumer integration test\n'

exec sh "$HERE/check_security_gate2.sh"
