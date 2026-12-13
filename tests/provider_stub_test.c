// SPDX-License-Identifier: GPL-3.0-only
// Behavioural test for the fail-closed stub provider.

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

int main(void)
{
    esp32s3_sec_backend_t backend;
    memset(&backend, 0, sizeof(backend));

    CHECK(esp32s3_sec_provider_init() == ESP32S3_SEC_ERR_UNSUPPORTED);
    CHECK(esp32s3_sec_provider_install_backend(&backend) ==
          ESP32S3_SEC_ERR_UNSUPPORTED);

    uint8_t digest[32];
    memset(digest, 0xAA, sizeof(digest));
    CHECK(esp32s3_sec_identity_digest(digest) ==
          ESP32S3_SEC_ERR_UNSUPPORTED);
    for (size_t i = 0; i < sizeof(digest); i++) {
        CHECK(digest[i] == 0x00u);
    }

    uint8_t challenge[32] = {0};
    uint8_t signature[32] = {0};
    CHECK(esp32s3_sec_challenge_verify(challenge, signature, 32) ==
          ESP32S3_SEC_ERR_UNSUPPORTED);

    esp32s3_sec_provisioning_record_t record;
    memset(&record, 0xAA, sizeof(record));
    CHECK(esp32s3_sec_provisioning_record_get(&record) ==
          ESP32S3_SEC_ERR_UNSUPPORTED);
    CHECK(record.state == ESP32S3_SEC_STATE_BLANK);
    CHECK(record.security_generation == 0u);

    esp32s3_sec_generation_t gen;
    memset(&gen, 0xAA, sizeof(gen));
    CHECK(esp32s3_sec_generation_get(&gen) == ESP32S3_SEC_ERR_UNSUPPORTED);
    CHECK(gen.generation == 0u);

    esp32s3_sec_trust_state_t trust;
    CHECK(esp32s3_sec_trust_state_get(&trust) == ESP32S3_SEC_ERR_BLOCKED);
    CHECK(trust.blocked);
    CHECK(strstr(trust.reason, "STUB") != NULL);

    uint8_t wrapped[4] = {1, 2, 3, 4};
    esp32s3_sec_model_key_request_t req;
    memset(&req, 0, sizeof(req));
    req.wrapped_key = wrapped;
    req.wrapped_key_len = sizeof(wrapped);
    uint8_t out[32];
    memset(out, 0xCC, sizeof(out));
    size_t out_len = 99u;
    CHECK(esp32s3_sec_model_key(&req, out, sizeof(out), &out_len) ==
          ESP32S3_SEC_ERR_UNSUPPORTED);
    CHECK(out_len == 0u);
    for (size_t i = 0; i < sizeof(out); i++) {
        CHECK(out[i] == 0x00u);
    }

    printf("PASS provider stub fail-closed\n");
    return 0;
}
