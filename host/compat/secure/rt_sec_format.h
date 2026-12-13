// SPDX-License-Identifier: GPL-3.0-only
// Host-only compatibility shim for the runtime SHA-256 API.
//
// Several migrated M4 probes were written against the runtime
// `secure/rt_sec_format.h` streaming API. The security repository does not
// vendor the runtime wire-format code. This shim implements the small SHA-256
// surface those probes use on top of the single vendored SHA-256 copy in
// `third_party/sha256/`.
//
// It is test support only. It is not product code and it makes no hardware
// claim. Inputs are buffered; the buffer is sized for the host probes and any
// overflow fails closed to a zero digest.

#ifndef RT_SEC_FORMAT_H
#define RT_SEC_FORMAT_H

#include <stddef.h>
#include <stdint.h>

#define RT_SEC_SHA256_BYTES 32u
#define RT_SEC_SHIM_BUFFER_BYTES 16384u

typedef struct {
    uint8_t buffer[RT_SEC_SHIM_BUFFER_BYTES];
    size_t length;
    int overflow;
} rt_sec_sha256_t;

void rt_sec_sha256_init(rt_sec_sha256_t *ctx);
void rt_sec_sha256_update(rt_sec_sha256_t *ctx, const void *data, size_t len);
void rt_sec_sha256_final(rt_sec_sha256_t *ctx, uint8_t out[RT_SEC_SHA256_BYTES]);

void rt_sec_sha256(const void *data, size_t len,
                   uint8_t out[RT_SEC_SHA256_BYTES]);
void rt_sec_hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out[RT_SEC_SHA256_BYTES]);

#endif
