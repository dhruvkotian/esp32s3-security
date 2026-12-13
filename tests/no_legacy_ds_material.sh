#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Regression guard: the published DS test key and its fixed HMAC key must not
# return. The check uses hashes and explicit sentinels, never the key material
# itself, so the guard does not recreate the artifact it forbids.
#
# Run from the repository root: sh tests/no_legacy_ds_material.sh

set -u

fail=0
pass() { printf 'PASS  %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; fail=$((fail + 1)); }

# Digest of the old committed vector and the four legacy fixtures.
OLD_VECTOR=337f5351cea69f4fa9add55ae1a3b8f2d0bafa4baed681668a7caaa194f8e673
OLD_FIXTURES="6f1acb17bc7f3938791e4b32fe18b9da5eacf7d532d44e0ca3d9d353f5355838
6e4cbfc9baf308565dda19f2b2c96f19f9ab232d62407a75a667120993d7548d
a473f0ccff70c9dc60ff549087c290dd408599baad347f6b4a9786258a7e450a
ff5ebf3f6623728bd81dee917aa75e330a0948fe5fe336056154b3f495c376d9"

for forbidden in \
    host/m4_ds_params_vector.h \
    logs/m4/gate3-readiness/ds-params/rsa3072.json \
    logs/m4/gate3-readiness/ds-params/rsa3072.dsrec \
    logs/m4/gate3-readiness/ds-params/record.json \
    logs/m4/gate3-readiness/ds-params/reference-run.json; do
    if [ -e "$forbidden" ]; then
        bad "legacy artifact absent: $forbidden"
    else
        pass "legacy artifact absent: $forbidden"
    fi
done

found=$(find . -type f \( -name '*.c' -o -name '*.h' -o -name '*.py' \
    -o -name '*.json' -o -name '*.sh' -o -name '*.md' -o -name '*.dsrec' \) \
    -not -path './.git/*' -print0 |
    xargs -0 -r sha256sum 2>/dev/null |
    awk -v old="$OLD_VECTOR" -v list="$OLD_FIXTURES" '
        BEGIN { n = split(list, a, "\n"); for (i = 1; i <= n; i++) bad[a[i]] = 1 }
        bad[$1] || $1 == old { print $2 }')
if [ -n "$found" ]; then
    printf '%s\n' "$found"
    bad "no file matches a legacy DS artifact digest"
else
    pass "no file matches a legacy DS artifact digest"
fi

if grep -rn --exclude-dir=.git --exclude-dir=build \
        -E 'bytes\(\[0x11\]\)|HMAC_KEY *= *bytes' . \
        >/tmp/m4-legacy-ds-grep.out 2>&1; then
    cat /tmp/m4-legacy-ds-grep.out
    bad "no source embeds the old fixed HMAC key"
else
    pass "no source embeds the old fixed HMAC key"
fi

# The key is 32 bytes of the same value. Three consecutive bytes are enough to
# identify a literal encoding without reproducing the key.
if grep -rn --exclude-dir=.git --exclude-dir=build \
        -E '0x11,[[:space:]]*0x11,[[:space:]]*0x11|\\x11\\x11\\x11' . \
        >/tmp/m4-legacy-ds-repeat.out 2>&1; then
    cat /tmp/m4-legacy-ds-repeat.out
    bad "no source embeds a repeated legacy key byte pattern"
else
    pass "no source embeds a repeated legacy key byte pattern"
fi

# The vector header is generated under build/ and must never be tracked.
if git ls-files --error-unmatch host/m4_ds_params_vector.h >/dev/null 2>&1; then
    bad "the generated DS vector is not tracked"
else
    pass "the generated DS vector is not tracked"
fi

if [ "$fail" -ne 0 ]; then
    printf '\nlegacy DS material guard FAIL (%s failure(s))\n' "$fail"
    exit 1
fi
printf '\nlegacy DS material guard PASS\n'
