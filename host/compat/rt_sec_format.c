// SPDX-License-Identifier: GPL-3.0-only
// Host-only compatibility shim. See host/compat/secure/rt_sec_format.h.

#include "secure/rt_sec_format.h"

#include <string.h>

#include "sha256.h"

void rt_sec_sha256_init(rt_sec_sha256_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
}

void rt_sec_sha256_update(rt_sec_sha256_t *ctx, const void *data, size_t len)
{
    if (ctx->overflow) {
        return;
    }
    if (len > sizeof(ctx->buffer) - ctx->length) {
        ctx->overflow = 1;
        return;
    }
    if (len != 0u) {
        memcpy(ctx->buffer + ctx->length, data, len);
        ctx->length += len;
    }
}

void rt_sec_sha256_final(rt_sec_sha256_t *ctx, uint8_t out[RT_SEC_SHA256_BYTES])
{
    if (ctx->overflow) {
        memset(out, 0, RT_SEC_SHA256_BYTES);
    } else {
        fake_sha256(ctx->buffer, ctx->length, out);
    }
    memset(ctx, 0, sizeof(*ctx));
}

void rt_sec_sha256(const void *data, size_t len,
                   uint8_t out[RT_SEC_SHA256_BYTES])
{
    fake_sha256((const uint8_t *)data, len, out);
}

void rt_sec_hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out[RT_SEC_SHA256_BYTES])
{
    fake_hmac_sha256(key, key_len, msg, msg_len, out);
}
