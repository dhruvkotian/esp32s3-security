// SPDX-License-Identifier: GPL-3.0-only
// ESP32-S3 device security provider interface.
//
// This header is the canonical ABI between the security library and an
// application consumer. This repository owns the header and implements the
// interface. The pinned digest records the exact bytes a consumer can verify.
//
// One and only one provider implementation may be linked into a program: the
// real provider or the stub provider. Linking both is a duplicate symbol error
// by design and is rejected by the build.

#ifndef ESP32S3_SECURITY_PROVIDER_H
#define ESP32S3_SECURITY_PROVIDER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ESP32S3_SEC_PROVIDER_ABI_VERSION 1u

// Maximum model key length accepted by esp32s3_sec_model_key(). A caller must
// provide an output buffer of at least this size. A shorter buffer is rejected
// before any plaintext is written.
#define ESP32S3_SEC_MODEL_KEY_MAX 32u

#define ESP32S3_SEC_IDENTITY_DIGEST_BYTES 32u
#define ESP32S3_SEC_CHALLENGE_BYTES 32u
#define ESP32S3_SEC_SIGNATURE_MAX 512u
#define ESP32S3_SEC_TRUST_REASON_BYTES 64u

typedef enum {
    ESP32S3_SEC_OK = 0,
    ESP32S3_SEC_ERR_ARGUMENT = -1,
    ESP32S3_SEC_ERR_BUFFER_TOO_SMALL = -2,
    ESP32S3_SEC_ERR_NOT_PROVISIONED = -3,
    ESP32S3_SEC_ERR_VERIFY = -4,
    ESP32S3_SEC_ERR_REPLAY = -5,
    ESP32S3_SEC_ERR_BLOCKED = -6,
    ESP32S3_SEC_ERR_UNSUPPORTED = -7,
    ESP32S3_SEC_ERR_STATE = -8
} esp32s3_sec_status_t;

typedef enum {
    ESP32S3_SEC_STATE_BLANK = 0,
    ESP32S3_SEC_STATE_KEYS_READY = 1,
    ESP32S3_SEC_STATE_PROVISIONED = 2,
    ESP32S3_SEC_STATE_PRODUCTION_PENDING = 3,
    ESP32S3_SEC_STATE_PRODUCTION_ACTIVE = 4
} esp32s3_sec_state_t;

typedef enum {
    ESP32S3_SEC_TRUST_UNKNOWN = 0,
    ESP32S3_SEC_TRUST_KAT = 1,
    ESP32S3_SEC_TRUST_QUALIFICATION = 2,
    ESP32S3_SEC_TRUST_PRODUCTION = 3
} esp32s3_sec_trust_class_t;

typedef struct {
    esp32s3_sec_state_t state;
    uint32_t security_generation;
    uint32_t model_version;
    uint32_t release_key_generation;
    uint8_t identity_digest[ESP32S3_SEC_IDENTITY_DIGEST_BYTES];
} esp32s3_sec_provisioning_record_t;

typedef struct {
    uint32_t generation;
    bool terminal;
    bool can_advance;
} esp32s3_sec_generation_t;

typedef struct {
    esp32s3_sec_trust_class_t trust_class;
    bool blocked;
    char reason[ESP32S3_SEC_TRUST_REASON_BYTES];
} esp32s3_sec_trust_state_t;

// A request to unwrap one model key. The provider reads this structure and the
// pointed-to wrapped bytes only for the duration of the call. The caller may
// free or overwrite both immediately after the call returns.
typedef struct {
    const uint8_t *wrapped_key;
    size_t wrapped_key_len;
    uint32_t key_generation;
    uint8_t key_id;
    uint8_t reserved[3];
} esp32s3_sec_model_key_request_t;

// Platform backend table. The real provider copies this table by value. It
// does not retain the caller's table pointer and does not retain any buffer
// passed to a backend function.
typedef struct {
    void *ctx;
    esp32s3_sec_status_t (*identity_digest)(
        void *ctx, uint8_t out[ESP32S3_SEC_IDENTITY_DIGEST_BYTES]);
    esp32s3_sec_status_t (*challenge_verify)(
        void *ctx, const uint8_t challenge[ESP32S3_SEC_CHALLENGE_BYTES],
        const uint8_t *signature, size_t signature_len);
    esp32s3_sec_status_t (*provisioning_record_get)(
        void *ctx, esp32s3_sec_provisioning_record_t *out);
    esp32s3_sec_status_t (*generation_get)(
        void *ctx, esp32s3_sec_generation_t *out);
    esp32s3_sec_status_t (*trust_state_get)(
        void *ctx, esp32s3_sec_trust_state_t *out);
    esp32s3_sec_status_t (*model_key_unwrap)(
        void *ctx, const esp32s3_sec_model_key_request_t *request,
        uint8_t *out, size_t out_cap, size_t *out_len);
} esp32s3_sec_backend_t;

const char *esp32s3_sec_status_name(esp32s3_sec_status_t status);
const char *esp32s3_sec_state_name(esp32s3_sec_state_t state);
const char *esp32s3_sec_trust_name(esp32s3_sec_trust_class_t trust_class);

// Initialise the linked provider. It returns ESP32S3_SEC_ERR_NOT_PROVISIONED
// when the real provider has no backend installed. The stub provider returns
// ESP32S3_SEC_OK and is test-only.
esp32s3_sec_status_t esp32s3_sec_provider_init(void);

// Install the platform backend. The real provider copies the table by value.
// The stub provider returns ESP32S3_SEC_ERR_UNSUPPORTED.
esp32s3_sec_status_t esp32s3_sec_provider_install_backend(
    const esp32s3_sec_backend_t *backend);

esp32s3_sec_status_t esp32s3_sec_identity_digest(
    uint8_t out[ESP32S3_SEC_IDENTITY_DIGEST_BYTES]);

esp32s3_sec_status_t esp32s3_sec_challenge_verify(
    const uint8_t challenge[ESP32S3_SEC_CHALLENGE_BYTES],
    const uint8_t *signature, size_t signature_len);

esp32s3_sec_status_t esp32s3_sec_provisioning_record_get(
    esp32s3_sec_provisioning_record_t *out);

esp32s3_sec_status_t esp32s3_sec_generation_get(
    esp32s3_sec_generation_t *out);

esp32s3_sec_status_t esp32s3_sec_trust_state_get(
    esp32s3_sec_trust_state_t *out);

// Unwrap one model key into a caller-owned buffer.
//
// Ownership and lifetime contract:
// - The caller owns `out`. The provider never retains `out`, `request` or
//   `request->wrapped_key`, and returns no provider-owned pointer.
// - The plaintext exists only for the duration of this call. Any internal
//   scratch buffer is zeroised before return.
// - The provider caches nothing. A second call re-derives or re-unwraps.
// - The provider never logs key material.
// - `out_cap` must be at least ESP32S3_SEC_MODEL_KEY_MAX. A smaller buffer
//   returns ESP32S3_SEC_ERR_BUFFER_TOO_SMALL and writes no plaintext.
// - On success `*out_len` is in 1..ESP32S3_SEC_MODEL_KEY_MAX and exactly that
//   many bytes at `out` are valid. Bytes beyond `*out_len` are not touched.
// - On any error `out[0..min(out_cap, ESP32S3_SEC_MODEL_KEY_MAX))` is zeroed.
esp32s3_sec_status_t esp32s3_sec_model_key(
    const esp32s3_sec_model_key_request_t *request,
    uint8_t *out, size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif
