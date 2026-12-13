// SPDX-License-Identifier: GPL-3.0-only
// Consumer harness for the model_key tile lifetime contract.
//
// The provider owns the unwrap and returns plaintext into a caller buffer. It
// cannot clear caller memory after the call. This harness is the executable
// reference for the caller half of the contract: retrieve the key immediately
// before one authenticated tile operation, use it for that tile only, and zero
// it at the call site before doing anything else.
//
// It also proves that the provider caches nothing: a second tile retrieves a
// key again through a second unwrap call. The harness is host only.

#include "esp32s3_security_provider.h"

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                        \
        }                                                                    \
    } while (0)

static int g_unwrap_calls;

static void caller_zero(void *buffer, size_t length)
{
    volatile unsigned char *p = (volatile unsigned char *)buffer;
    while (length-- > 0u) {
        *p++ = 0u;
    }
}

static esp32s3_sec_status_t be_identity(void *ctx, uint8_t out[32])
{
    (void)ctx;
    memset(out, 0x11, 32);
    return ESP32S3_SEC_OK;
}

static esp32s3_sec_status_t be_challenge(void *ctx, const uint8_t challenge[32],
                                         const uint8_t *signature,
                                         size_t signature_len)
{
    (void)ctx;
    (void)challenge;
    (void)signature;
    (void)signature_len;
    return ESP32S3_SEC_OK;
}

static esp32s3_sec_status_t be_record(void *ctx,
                                      esp32s3_sec_provisioning_record_t *out)
{
    (void)ctx;
    memset(out, 0, sizeof(*out));
    out->state = ESP32S3_SEC_STATE_PROVISIONED;
    out->security_generation = 1u;
    return ESP32S3_SEC_OK;
}

static esp32s3_sec_status_t be_generation(void *ctx,
                                          esp32s3_sec_generation_t *out)
{
    (void)ctx;
    out->generation = 1u;
    out->terminal = false;
    out->can_advance = true;
    return ESP32S3_SEC_OK;
}

static esp32s3_sec_status_t be_trust(void *ctx,
                                     esp32s3_sec_trust_state_t *out)
{
    (void)ctx;
    memset(out, 0, sizeof(*out));
    out->trust_class = ESP32S3_SEC_TRUST_QUALIFICATION;
    return ESP32S3_SEC_OK;
}

static esp32s3_sec_status_t be_unwrap(
    void *ctx, const esp32s3_sec_model_key_request_t *request,
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    (void)ctx;
    g_unwrap_calls++;
    if (out_cap < ESP32S3_SEC_MODEL_KEY_MAX) {
        return ESP32S3_SEC_ERR_BUFFER_TOO_SMALL;
    }
    for (size_t i = 0; i < ESP32S3_SEC_MODEL_KEY_MAX; i++) {
        out[i] = (uint8_t)(request->wrapped_key[i % request->wrapped_key_len] ^
                           request->key_id);
    }
    *out_len = ESP32S3_SEC_MODEL_KEY_MAX;
    return ESP32S3_SEC_OK;
}

int main(void)
{
    esp32s3_sec_backend_t backend;
    memset(&backend, 0, sizeof(backend));
    backend.identity_digest = be_identity;
    backend.challenge_verify = be_challenge;
    backend.provisioning_record_get = be_record;
    backend.generation_get = be_generation;
    backend.trust_state_get = be_trust;
    backend.model_key_unwrap = be_unwrap;

    CHECK(esp32s3_sec_provider_install_backend(&backend) == ESP32S3_SEC_OK);
    CHECK(esp32s3_sec_provider_init() == ESP32S3_SEC_OK);

    uint8_t wrapped[8] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80};
    esp32s3_sec_model_key_request_t request;
    memset(&request, 0, sizeof(request));
    request.wrapped_key = wrapped;
    request.wrapped_key_len = sizeof(wrapped);
    request.key_generation = 3u;
    request.key_id = 0x2Au;

    // One tile operation. The key is retrieved immediately before it.
    uint8_t key[ESP32S3_SEC_MODEL_KEY_MAX];
    size_t key_len = 0u;
    memset(key, 0xCC, sizeof(key));
    CHECK(esp32s3_sec_model_key(&request, key, sizeof(key), &key_len) ==
          ESP32S3_SEC_OK);
    CHECK(key_len == ESP32S3_SEC_MODEL_KEY_MAX);

    uint8_t ciphertext[16];
    uint8_t plaintext[16];
    for (size_t i = 0; i < sizeof(ciphertext); i++) {
        ciphertext[i] = (uint8_t)(i + 1u);
    }
    for (size_t i = 0; i < sizeof(plaintext); i++) {
        plaintext[i] = (uint8_t)(ciphertext[i] ^ key[i]);
    }

    // The tile is complete. Zero the key before any other work.
    caller_zero(key, sizeof(key));
    for (size_t i = 0; i < sizeof(key); i++) {
        CHECK(key[i] == 0x00u);
    }

    // A second tile must unwrap again. Nothing was cached from the first tile.
    int calls_before = g_unwrap_calls;
    key_len = 0u;
    CHECK(esp32s3_sec_model_key(&request, key, sizeof(key), &key_len) ==
          ESP32S3_SEC_OK);
    CHECK(g_unwrap_calls == calls_before + 1);
    CHECK(key_len == ESP32S3_SEC_MODEL_KEY_MAX);

    // The expected plaintext uses the fresh key. The zeroised first key is not
    // reused: with an all-zero key the first byte would equal the ciphertext.
    CHECK(plaintext[0] == (uint8_t)(ciphertext[0] ^ (wrapped[0] ^ 0x2Au)));
    CHECK(plaintext[0] != ciphertext[0]);
    caller_zero(key, sizeof(key));

    printf("PASS  model_key consumer uses one key for one tile and zeroises it immediately\n");
    return 0;
}
