// SPDX-License-Identifier: GPL-3.0-only
// Real ESP32-S3 security provider.
//
// This implementation owns the ABI contract: argument checks, size checks,
// fail-closed zeroisation and model key lifetime. It delegates device-specific
// work to an installed backend table. The table is copied by value, so the
// caller may release it after installation. No key material is cached.

#include "esp32s3_sec_provider_select.h"

#if !defined(ESP32S3_SEC_PROVIDER_REAL)
#error "this source requires ESP32S3_SEC_PROVIDER_REAL"
#endif

#include "esp32s3_security_provider.h"
#include "esp32s3_sec_provider_util.h"

#include <string.h>

static esp32s3_sec_backend_t g_backend;
static bool g_installed;

static void zero_out(uint8_t *out, size_t cap)
{
    if (out != NULL && cap != 0u) {
        esp32s3_sec_secure_zero(out, cap);
    }
}

static bool backend_complete(const esp32s3_sec_backend_t *backend)
{
    return backend->identity_digest != NULL &&
           backend->challenge_verify != NULL &&
           backend->provisioning_record_get != NULL &&
           backend->generation_get != NULL &&
           backend->trust_state_get != NULL &&
           backend->model_key_unwrap != NULL;
}

esp32s3_sec_status_t esp32s3_sec_provider_init(void)
{
    return g_installed ? ESP32S3_SEC_OK : ESP32S3_SEC_ERR_NOT_PROVISIONED;
}

esp32s3_sec_status_t esp32s3_sec_provider_install_backend(
    const esp32s3_sec_backend_t *backend)
{
    if (backend == NULL || !backend_complete(backend)) {
        return ESP32S3_SEC_ERR_ARGUMENT;
    }
    g_backend = *backend;
    g_installed = true;
    return ESP32S3_SEC_OK;
}

esp32s3_sec_status_t esp32s3_sec_identity_digest(
    uint8_t out[ESP32S3_SEC_IDENTITY_DIGEST_BYTES])
{
    if (out == NULL) {
        return ESP32S3_SEC_ERR_ARGUMENT;
    }
    if (!g_installed) {
        zero_out(out, ESP32S3_SEC_IDENTITY_DIGEST_BYTES);
        return ESP32S3_SEC_ERR_NOT_PROVISIONED;
    }
    esp32s3_sec_status_t status = g_backend.identity_digest(g_backend.ctx, out);
    if (status != ESP32S3_SEC_OK) {
        zero_out(out, ESP32S3_SEC_IDENTITY_DIGEST_BYTES);
    }
    return status;
}

esp32s3_sec_status_t esp32s3_sec_challenge_verify(
    const uint8_t challenge[ESP32S3_SEC_CHALLENGE_BYTES],
    const uint8_t *signature, size_t signature_len)
{
    if (challenge == NULL || signature == NULL || signature_len == 0u ||
        signature_len > ESP32S3_SEC_SIGNATURE_MAX) {
        return ESP32S3_SEC_ERR_ARGUMENT;
    }
    if (!g_installed) {
        return ESP32S3_SEC_ERR_NOT_PROVISIONED;
    }
    return g_backend.challenge_verify(g_backend.ctx, challenge,
                                      signature, signature_len);
}

esp32s3_sec_status_t esp32s3_sec_provisioning_record_get(
    esp32s3_sec_provisioning_record_t *out)
{
    if (out == NULL) {
        return ESP32S3_SEC_ERR_ARGUMENT;
    }
    if (!g_installed) {
        memset(out, 0, sizeof(*out));
        return ESP32S3_SEC_ERR_NOT_PROVISIONED;
    }
    esp32s3_sec_status_t status =
        g_backend.provisioning_record_get(g_backend.ctx, out);
    if (status != ESP32S3_SEC_OK) {
        memset(out, 0, sizeof(*out));
        return status;
    }
    if ((unsigned)out->state > (unsigned)ESP32S3_SEC_STATE_PRODUCTION_ACTIVE ||
        out->security_generation > 16u) {
        memset(out, 0, sizeof(*out));
        return ESP32S3_SEC_ERR_STATE;
    }
    return ESP32S3_SEC_OK;
}

esp32s3_sec_status_t esp32s3_sec_generation_get(
    esp32s3_sec_generation_t *out)
{
    if (out == NULL) {
        return ESP32S3_SEC_ERR_ARGUMENT;
    }
    if (!g_installed) {
        memset(out, 0, sizeof(*out));
        return ESP32S3_SEC_ERR_NOT_PROVISIONED;
    }
    esp32s3_sec_status_t status = g_backend.generation_get(g_backend.ctx, out);
    if (status != ESP32S3_SEC_OK) {
        memset(out, 0, sizeof(*out));
        return status;
    }
    if (out->generation > 16u ||
        out->terminal != (out->generation == 16u) ||
        out->can_advance != (out->generation < 16u)) {
        memset(out, 0, sizeof(*out));
        return ESP32S3_SEC_ERR_STATE;
    }
    return ESP32S3_SEC_OK;
}

esp32s3_sec_status_t esp32s3_sec_trust_state_get(
    esp32s3_sec_trust_state_t *out)
{
    if (out == NULL) {
        return ESP32S3_SEC_ERR_ARGUMENT;
    }
    if (!g_installed) {
        memset(out, 0, sizeof(*out));
        out->blocked = true;
        return ESP32S3_SEC_ERR_NOT_PROVISIONED;
    }
    esp32s3_sec_status_t status = g_backend.trust_state_get(g_backend.ctx, out);
    if (status != ESP32S3_SEC_OK) {
        memset(out, 0, sizeof(*out));
        out->blocked = true;
        return status;
    }
    if ((unsigned)out->trust_class > (unsigned)ESP32S3_SEC_TRUST_PRODUCTION) {
        memset(out, 0, sizeof(*out));
        out->blocked = true;
        return ESP32S3_SEC_ERR_STATE;
    }
    out->reason[ESP32S3_SEC_TRUST_REASON_BYTES - 1u] = '\0';
    return ESP32S3_SEC_OK;
}

esp32s3_sec_status_t esp32s3_sec_model_key(
    const esp32s3_sec_model_key_request_t *request,
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    uint8_t scratch[ESP32S3_SEC_MODEL_KEY_MAX];
    size_t scratch_len = 0u;

    if (out_len == NULL) {
        return ESP32S3_SEC_ERR_ARGUMENT;
    }
    *out_len = 0u;
    if (out == NULL || request == NULL) {
        return ESP32S3_SEC_ERR_ARGUMENT;
    }
    if (out_cap < ESP32S3_SEC_MODEL_KEY_MAX) {
        zero_out(out, out_cap < ESP32S3_SEC_MODEL_KEY_MAX
                          ? out_cap : ESP32S3_SEC_MODEL_KEY_MAX);
        return ESP32S3_SEC_ERR_BUFFER_TOO_SMALL;
    }
    if (request->wrapped_key == NULL || request->wrapped_key_len == 0u) {
        zero_out(out, ESP32S3_SEC_MODEL_KEY_MAX);
        return ESP32S3_SEC_ERR_ARGUMENT;
    }
    if (!g_installed) {
        zero_out(out, ESP32S3_SEC_MODEL_KEY_MAX);
        return ESP32S3_SEC_ERR_NOT_PROVISIONED;
    }

    esp32s3_sec_status_t status = g_backend.model_key_unwrap(
        g_backend.ctx, request, scratch, sizeof(scratch), &scratch_len);
    if (status != ESP32S3_SEC_OK) {
        esp32s3_sec_secure_zero(scratch, sizeof(scratch));
        zero_out(out, ESP32S3_SEC_MODEL_KEY_MAX);
        return status;
    }
    if (scratch_len == 0u || scratch_len > ESP32S3_SEC_MODEL_KEY_MAX) {
        esp32s3_sec_secure_zero(scratch, sizeof(scratch));
        zero_out(out, ESP32S3_SEC_MODEL_KEY_MAX);
        return ESP32S3_SEC_ERR_STATE;
    }
    memcpy(out, scratch, scratch_len);
    esp32s3_sec_secure_zero(scratch, sizeof(scratch));
    *out_len = scratch_len;
    return ESP32S3_SEC_OK;
}
