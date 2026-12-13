// SPDX-License-Identifier: GPL-3.0-only
// Compile-time and run-time ABI conformance checks for the pinned provider
// header. This test links against the stub provider only to satisfy the symbol
// references; it does not exercise security behaviour.

#include "esp32s3_security_provider.h"

#include <stddef.h>
#include <stdio.h>

_Static_assert(ESP32S3_SEC_PROVIDER_ABI_VERSION == 1u, "ABI version");
_Static_assert(ESP32S3_SEC_MODEL_KEY_MAX == 32u, "max model key");
_Static_assert(ESP32S3_SEC_IDENTITY_DIGEST_BYTES == 32u, "identity digest");
_Static_assert(ESP32S3_SEC_CHALLENGE_BYTES == 32u, "challenge bytes");
_Static_assert(ESP32S3_SEC_SIGNATURE_MAX == 512u, "signature max");
_Static_assert(ESP32S3_SEC_TRUST_REASON_BYTES == 64u, "trust reason bytes");

_Static_assert(ESP32S3_SEC_OK == 0, "ok value");
_Static_assert(ESP32S3_SEC_ERR_ARGUMENT == -1, "argument value");
_Static_assert(ESP32S3_SEC_ERR_BUFFER_TOO_SMALL == -2, "buffer value");
_Static_assert(ESP32S3_SEC_ERR_NOT_PROVISIONED == -3, "not provisioned");
_Static_assert(ESP32S3_SEC_ERR_VERIFY == -4, "verify value");
_Static_assert(ESP32S3_SEC_ERR_REPLAY == -5, "replay value");
_Static_assert(ESP32S3_SEC_ERR_BLOCKED == -6, "blocked value");
_Static_assert(ESP32S3_SEC_ERR_UNSUPPORTED == -7, "unsupported value");
_Static_assert(ESP32S3_SEC_ERR_STATE == -8, "state value");

_Static_assert(ESP32S3_SEC_STATE_BLANK == 0, "blank state");
_Static_assert(ESP32S3_SEC_STATE_PRODUCTION_ACTIVE == 4, "active state");
_Static_assert(ESP32S3_SEC_TRUST_UNKNOWN == 0, "unknown trust");
_Static_assert(ESP32S3_SEC_TRUST_PRODUCTION == 3, "production trust");

_Static_assert(sizeof(((esp32s3_sec_provisioning_record_t *)0)->identity_digest)
                   == 32u, "record digest size");
_Static_assert(sizeof(((esp32s3_sec_trust_state_t *)0)->reason) == 64u,
               "trust reason size");
_Static_assert(offsetof(esp32s3_sec_model_key_request_t, wrapped_key) == 0u,
               "request pointer first");
_Static_assert(offsetof(esp32s3_sec_model_key_request_t, wrapped_key_len) >=
                   sizeof(void *), "length follows pointer");
_Static_assert(offsetof(esp32s3_sec_model_key_request_t, key_generation) >
                   offsetof(esp32s3_sec_model_key_request_t, wrapped_key_len),
               "generation after length");
_Static_assert(offsetof(esp32s3_sec_model_key_request_t, key_id) >
                   offsetof(esp32s3_sec_model_key_request_t, key_generation),
               "key id after generation");

int main(void)
{
    if (esp32s3_sec_status_name(ESP32S3_SEC_OK) == NULL ||
        esp32s3_sec_state_name(ESP32S3_SEC_STATE_BLANK) == NULL ||
        esp32s3_sec_trust_name(ESP32S3_SEC_TRUST_UNKNOWN) == NULL) {
        fprintf(stderr, "FAIL name lookup\n");
        return 1;
    }
    printf("PASS provider ABI\n");
    return 0;
}
