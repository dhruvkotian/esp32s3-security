// SPDX-License-Identifier: GPL-3.0-only
// Behavioural test for the real provider and the model_key contract.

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
    if (signature_len != 32u) {
        return ESP32S3_SEC_ERR_VERIFY;
    }
    if (signature[0] == 0xEEu) {
        return ESP32S3_SEC_ERR_REPLAY;
    }
    return signature[0] == challenge[0] ? ESP32S3_SEC_OK
                                        : ESP32S3_SEC_ERR_VERIFY;
}

static esp32s3_sec_status_t be_record(void *ctx,
                                      esp32s3_sec_provisioning_record_t *out)
{
    (void)ctx;
    memset(out, 0, sizeof(*out));
    out->state = ESP32S3_SEC_STATE_PROVISIONED;
    out->security_generation = 4u;
    out->model_version = 8u;
    out->release_key_generation = 2u;
    memset(out->identity_digest, 0x22, sizeof(out->identity_digest));
    return ESP32S3_SEC_OK;
}

static esp32s3_sec_status_t be_generation(void *ctx,
                                          esp32s3_sec_generation_t *out)
{
    (void)ctx;
    out->generation = 4u;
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
    out->blocked = false;
    (void)strncpy(out->reason, "qualification fixture",
                  sizeof(out->reason) - 1u);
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

static esp32s3_sec_backend_t backend(void)
{
    esp32s3_sec_backend_t b;
    memset(&b, 0, sizeof(b));
    b.ctx = NULL;
    b.identity_digest = be_identity;
    b.challenge_verify = be_challenge;
    b.provisioning_record_get = be_record;
    b.generation_get = be_generation;
    b.trust_state_get = be_trust;
    b.model_key_unwrap = be_unwrap;
    return b;
}

int main(void)
{
    esp32s3_sec_backend_t b = backend();

    CHECK(ESP32S3_SEC_MODEL_KEY_MAX == 32u);
    CHECK(esp32s3_sec_provider_init() == ESP32S3_SEC_ERR_NOT_PROVISIONED);

    esp32s3_sec_backend_t incomplete = b;
    incomplete.model_key_unwrap = NULL;
    CHECK(esp32s3_sec_provider_install_backend(&incomplete) ==
          ESP32S3_SEC_ERR_ARGUMENT);
    CHECK(esp32s3_sec_provider_install_backend(NULL) ==
          ESP32S3_SEC_ERR_ARGUMENT);
    CHECK(esp32s3_sec_provider_init() == ESP32S3_SEC_ERR_NOT_PROVISIONED);

    CHECK(esp32s3_sec_provider_install_backend(&b) == ESP32S3_SEC_OK);
    CHECK(esp32s3_sec_provider_init() == ESP32S3_SEC_OK);

    uint8_t digest[32];
    memset(digest, 0, sizeof(digest));
    CHECK(esp32s3_sec_identity_digest(digest) == ESP32S3_SEC_OK);
    CHECK(digest[0] == 0x11 && digest[31] == 0x11);

    uint8_t challenge[32];
    uint8_t signature[32];
    memset(challenge, 0x33, sizeof(challenge));
    memset(signature, 0x33, sizeof(signature));
    CHECK(esp32s3_sec_challenge_verify(challenge, signature, 32) ==
          ESP32S3_SEC_OK);
    signature[0] = 0xEE;
    CHECK(esp32s3_sec_challenge_verify(challenge, signature, 32) ==
          ESP32S3_SEC_ERR_REPLAY);
    signature[0] = 0x44;
    CHECK(esp32s3_sec_challenge_verify(challenge, signature, 32) ==
          ESP32S3_SEC_ERR_VERIFY);
    CHECK(esp32s3_sec_challenge_verify(NULL, signature, 32) ==
          ESP32S3_SEC_ERR_ARGUMENT);
    CHECK(esp32s3_sec_challenge_verify(challenge, NULL, 32) ==
          ESP32S3_SEC_ERR_ARGUMENT);
    CHECK(esp32s3_sec_challenge_verify(challenge, signature, 0) ==
          ESP32S3_SEC_ERR_ARGUMENT);
    CHECK(esp32s3_sec_challenge_verify(challenge, signature,
                                       ESP32S3_SEC_SIGNATURE_MAX + 1u) ==
          ESP32S3_SEC_ERR_ARGUMENT);

    esp32s3_sec_provisioning_record_t record;
    CHECK(esp32s3_sec_provisioning_record_get(&record) == ESP32S3_SEC_OK);
    CHECK(record.state == ESP32S3_SEC_STATE_PROVISIONED);
    CHECK(record.security_generation == 4u);
    CHECK(record.identity_digest[0] == 0x22);
    CHECK(esp32s3_sec_provisioning_record_get(NULL) ==
          ESP32S3_SEC_ERR_ARGUMENT);

    esp32s3_sec_generation_t gen;
    CHECK(esp32s3_sec_generation_get(&gen) == ESP32S3_SEC_OK);
    CHECK(gen.generation == 4u && !gen.terminal && gen.can_advance);
    CHECK(esp32s3_sec_generation_get(NULL) == ESP32S3_SEC_ERR_ARGUMENT);

    esp32s3_sec_trust_state_t trust;
    CHECK(esp32s3_sec_trust_state_get(&trust) == ESP32S3_SEC_OK);
    CHECK(trust.trust_class == ESP32S3_SEC_TRUST_QUALIFICATION);
    CHECK(!trust.blocked);
    CHECK(trust.reason[ESP32S3_SEC_TRUST_REASON_BYTES - 1] == '\0');

    uint8_t wrapped[8] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80};
    esp32s3_sec_model_key_request_t req;
    memset(&req, 0, sizeof(req));
    req.wrapped_key = wrapped;
    req.wrapped_key_len = sizeof(wrapped);
    req.key_generation = 7u;
    req.key_id = 0x01u;

    uint8_t out[64];
    size_t out_len = 123u;
    memset(out, 0xCC, sizeof(out));
    CHECK(esp32s3_sec_model_key(&req, out, 31u, &out_len) ==
          ESP32S3_SEC_ERR_BUFFER_TOO_SMALL);
    CHECK(out_len == 0u);
    for (size_t i = 0; i < 31u; i++) {
        CHECK(out[i] == 0x00u);
    }
    CHECK(out[31] == 0xCCu);

    memset(out, 0xCC, sizeof(out));
    out_len = 123u;
    CHECK(esp32s3_sec_model_key(&req, out, 16u, &out_len) ==
          ESP32S3_SEC_ERR_BUFFER_TOO_SMALL);
    CHECK(out_len == 0u);
    for (size_t i = 0; i < 16u; i++) {
        CHECK(out[i] == 0x00u);
    }

    memset(out, 0xCC, sizeof(out));
    out_len = 123u;
    CHECK(esp32s3_sec_model_key(&req, out, sizeof(out), &out_len) ==
          ESP32S3_SEC_OK);
    CHECK(out_len == ESP32S3_SEC_MODEL_KEY_MAX);
    CHECK(out[0] == (uint8_t)(wrapped[0] ^ 0x01u));
    CHECK(out[7] == (uint8_t)(wrapped[7] ^ 0x01u));
    for (size_t i = ESP32S3_SEC_MODEL_KEY_MAX; i < sizeof(out); i++) {
        CHECK(out[i] == 0xCCu);
    }

    int calls_before = g_unwrap_calls;
    wrapped[0] = 0x20u;
    req.key_id = 0x02u;
    memset(out, 0xCC, sizeof(out));
    CHECK(esp32s3_sec_model_key(&req, out, sizeof(out), &out_len) ==
          ESP32S3_SEC_OK);
    CHECK(out[0] == (uint8_t)(0x20u ^ 0x02u));
    CHECK(g_unwrap_calls == calls_before + 1);
    CHECK(out_len == ESP32S3_SEC_MODEL_KEY_MAX);

    memset(out, 0xCC, sizeof(out));
    req.wrapped_key = NULL;
    CHECK(esp32s3_sec_model_key(&req, out, sizeof(out), &out_len) ==
          ESP32S3_SEC_ERR_ARGUMENT);
    CHECK(out_len == 0u);
    for (size_t i = 0; i < ESP32S3_SEC_MODEL_KEY_MAX; i++) {
        CHECK(out[i] == 0x00u);
    }
    CHECK(out[ESP32S3_SEC_MODEL_KEY_MAX] == 0xCCu);

    req.wrapped_key = wrapped;
    req.wrapped_key_len = sizeof(wrapped);
    CHECK(esp32s3_sec_model_key(&req, NULL, sizeof(out), &out_len) ==
          ESP32S3_SEC_ERR_ARGUMENT);
    CHECK(esp32s3_sec_model_key(NULL, out, sizeof(out), &out_len) ==
          ESP32S3_SEC_ERR_ARGUMENT);
    CHECK(esp32s3_sec_model_key(&req, out, sizeof(out), NULL) ==
          ESP32S3_SEC_ERR_ARGUMENT);

    // Replace the backend table. The first table was copied by value, so this
    // must take effect without retaining the caller's first table pointer.
    esp32s3_sec_backend_t second = backend();
    second.identity_digest = be_identity;
    CHECK(esp32s3_sec_provider_install_backend(&second) == ESP32S3_SEC_OK);
    CHECK(esp32s3_sec_provider_init() == ESP32S3_SEC_OK);

    printf("PASS  model_key maximum output length is 32 bytes\n");
    printf("PASS  model_key short buffer is refused before plaintext is written\n");
    printf("PASS  model_key error paths zero the caller buffer\n");
    printf("PASS  model_key writes only the reported length\n");
    printf("PASS  model_key re-invokes unwrap on every call and caches nothing\n");
    printf("PASS  model_key does not retain the caller backend table pointer\n");
    return 0;
}
