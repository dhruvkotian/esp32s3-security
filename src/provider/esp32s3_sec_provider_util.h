// SPDX-License-Identifier: GPL-3.0-only
// Small helpers shared by the provider implementations.

#ifndef ESP32S3_SEC_PROVIDER_UTIL_H
#define ESP32S3_SEC_PROVIDER_UTIL_H

#include <stddef.h>
#include <stdint.h>

// Zero `bytes` bytes at `p`. The compiler must not elide the write.
void esp32s3_sec_secure_zero(void *p, size_t bytes);

// Copy at most `cap` bytes and zero the whole destination on failure. Returns
// the number of copied bytes, or 0 when the source does not fit.
size_t esp32s3_sec_copy_bounded(uint8_t *dst, size_t cap,
                                const uint8_t *src, size_t len);

#endif
