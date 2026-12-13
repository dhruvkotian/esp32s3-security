// SPDX-License-Identifier: GPL-3.0-only
// Status, state and trust names. This file defines no provider symbols, so it
// is compiled once alongside either provider implementation.

#include "esp32s3_security_provider.h"

const char *esp32s3_sec_status_name(esp32s3_sec_status_t status)
{
    switch (status) {
    case ESP32S3_SEC_OK: return "OK";
    case ESP32S3_SEC_ERR_ARGUMENT: return "ARGUMENT";
    case ESP32S3_SEC_ERR_BUFFER_TOO_SMALL: return "BUFFER_TOO_SMALL";
    case ESP32S3_SEC_ERR_NOT_PROVISIONED: return "NOT_PROVISIONED";
    case ESP32S3_SEC_ERR_VERIFY: return "VERIFY";
    case ESP32S3_SEC_ERR_REPLAY: return "REPLAY";
    case ESP32S3_SEC_ERR_BLOCKED: return "BLOCKED";
    case ESP32S3_SEC_ERR_UNSUPPORTED: return "UNSUPPORTED";
    case ESP32S3_SEC_ERR_STATE: return "STATE";
    default: return "UNKNOWN_STATUS";
    }
}

const char *esp32s3_sec_state_name(esp32s3_sec_state_t state)
{
    switch (state) {
    case ESP32S3_SEC_STATE_BLANK: return "BLANK";
    case ESP32S3_SEC_STATE_KEYS_READY: return "KEYS_READY";
    case ESP32S3_SEC_STATE_PROVISIONED: return "PROVISIONED";
    case ESP32S3_SEC_STATE_PRODUCTION_PENDING: return "PRODUCTION_PENDING";
    case ESP32S3_SEC_STATE_PRODUCTION_ACTIVE: return "PRODUCTION_ACTIVE";
    default: return "UNKNOWN_STATE";
    }
}

const char *esp32s3_sec_trust_name(esp32s3_sec_trust_class_t trust_class)
{
    switch (trust_class) {
    case ESP32S3_SEC_TRUST_UNKNOWN: return "UNKNOWN";
    case ESP32S3_SEC_TRUST_KAT: return "KAT";
    case ESP32S3_SEC_TRUST_QUALIFICATION: return "QUALIFICATION";
    case ESP32S3_SEC_TRUST_PRODUCTION: return "PRODUCTION";
    default: return "UNKNOWN_TRUST";
    }
}
