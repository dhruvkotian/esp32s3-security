// SPDX-License-Identifier: GPL-3.0-only
// Stub ESP32-S3 security provider.
//
// The stub exists so a build that explicitly does not want device security can
// link the provider interface. It is fail-closed: every security operation
// returns UNSUPPORTED or BLOCKED and no key material is ever produced. It is
// never a production provider and must not be selected in a production image.

#include "esp32s3_sec_provider_select.h"

#if !defined(ESP32S3_SEC_PROVIDER_STUB)
#error "this source requires ESP32S3_SEC_PROVIDER_STUB"
#endif

#include "esp32s3_security_provider.h"
#include "esp32s3_sec_provider_util.h"

#include <string.h>

static void zero_out(uint8_t *out, size_t cap)
{
    if (out != NULL && cap != 0u) {
        esp32s3_sec_secure_zero(out, cap);
    }
}

esp32s3_sec_status_t esp32s3_sec_provider_init(void)
{
    return ESP32S3_SEC_ERR_UNSUPPORTED;
}

esp32s3_sec_status_t esp32s3_sec_provider_install_backend(
    const esp32s3_sec_backend_t *backend)
{
    (void)backend;
    return ESP32S3_SEC_ERR_UNSUPPORTED;
}

esp32s3_sec_status_t esp32s3_sec_identity_digest(
    uint8_t out[ESP32S3_SEC_IDENTITY_DIGEST_BYTES])
{
    zero_out(out, ESP32S3_SEC_IDENTITY_DIGEST_BYTES);
    return ESP32S3_SEC_ERR_UNSUPPORTED;
}

esp32s3_sec_status_t esp32s3_sec_challenge_verify(
    const uint8_t challenge[ESP32S3_SEC_CHALLENGE_BYTES],
    const uint8_t *signature, size_t signature_len)
{
    (void)challenge;
    (void)signature;
    (void)signature_len;
    return ESP32S3_SEC_ERR_UNSUPPORTED;
}

esp32s3_sec_status_t esp32s3_sec_provisioning_record_get(
    esp32s3_sec_provisioning_record_t *out)
{
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    return ESP32S3_SEC_ERR_UNSUPPORTED;
}

esp32s3_sec_status_t esp32s3_sec_generation_get(
    esp32s3_sec_generation_t *out)
{
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    return ESP32S3_SEC_ERR_UNSUPPORTED;
}

esp32s3_sec_status_t esp32s3_sec_trust_state_get(
    esp32s3_sec_trust_state_t *out)
{
    if (out == NULL) {
        return ESP32S3_SEC_ERR_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    out->trust_class = ESP32S3_SEC_TRUST_UNKNOWN;
    out->blocked = true;
    (void)strncpy(out->reason, "STUB PROVIDER, NOT FOR PRODUCTION",
                  sizeof(out->reason) - 1u);
    out->reason[sizeof(out->reason) - 1u] = '\0';
    return ESP32S3_SEC_ERR_BLOCKED;
}

esp32s3_sec_status_t esp32s3_sec_model_key(
    const esp32s3_sec_model_key_request_t *request,
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    (void)request;
    if (out_len != NULL) {
        *out_len = 0u;
    }
    if (out != NULL && out_cap != 0u) {
        zero_out(out, out_cap < ESP32S3_SEC_MODEL_KEY_MAX
                          ? out_cap : ESP32S3_SEC_MODEL_KEY_MAX);
    }
    return ESP32S3_SEC_ERR_UNSUPPORTED;
}
