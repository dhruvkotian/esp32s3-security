// SPDX-License-Identifier: GPL-3.0-only
// Differential regression between the vendored SHA-256 and a pinned reference
// implementation. Both are compiled into this test; the reference tree is
// passed as an include and source path by the build command.

#include "sha256.h"
#include "secure/rt_sec_format.h"

#include <stdio.h>
#include <string.h>

static int compare(const uint8_t *data, size_t len)
{
    uint8_t vendor[32];
    uint8_t reference[32];
    fake_sha256(data, len, vendor);
    rt_sec_sha256(data, len, reference);
    if (memcmp(vendor, reference, 32) != 0) {
        fprintf(stderr, "FAIL differential mismatch at length %zu\n", len);
        return 1;
    }
    return 0;
}

int main(void)
{
    uint8_t buf[4096];
    for (size_t i = 0; i < sizeof(buf); i++) {
        buf[i] = (uint8_t)((i * 37u + 11u) & 0xffu);
    }
    for (size_t len = 0; len <= sizeof(buf); len = len * 2u + 1u) {
        if (compare(buf, len) != 0) {
            return 1;
        }
        if (len == 4095u) {
            break;
        }
    }
    if (compare(buf, 0) != 0 || compare(buf, 1) != 0 ||
        compare(buf, 31) != 0 || compare(buf, 32) != 0 ||
        compare(buf, 55) != 0 || compare(buf, 56) != 0 ||
        compare(buf, 63) != 0 || compare(buf, 64) != 0 ||
        compare(buf, 65) != 0 || compare(buf, 4096) != 0) {
        return 1;
    }
    printf("PASS SHA-256 differential against pinned runtime\n");
    return 0;
}
