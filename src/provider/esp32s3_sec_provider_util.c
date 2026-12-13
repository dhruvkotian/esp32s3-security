// SPDX-License-Identifier: GPL-3.0-only

#include "esp32s3_sec_provider_util.h"

#include <string.h>

void esp32s3_sec_secure_zero(void *p, size_t bytes)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (bytes--) {
        *v++ = 0u;
    }
}

size_t esp32s3_sec_copy_bounded(uint8_t *dst, size_t cap,
                                const uint8_t *src, size_t len)
{
    if (dst == NULL || src == NULL || len == 0u || len > cap) {
        if (dst != NULL && cap != 0u) {
            esp32s3_sec_secure_zero(dst, cap);
        }
        return 0u;
    }
    memcpy(dst, src, len);
    if (len < cap) {
        esp32s3_sec_secure_zero(dst + len, cap - len);
    }
    return len;
}
