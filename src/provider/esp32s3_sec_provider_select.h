// SPDX-License-Identifier: GPL-3.0-only
// Compile-time provider selection guard.
//
// Exactly one provider implementation must be selected. The guard is included
// by both implementations, so compiling a provider without its selector fails
// and compiling both selectors in one translation unit fails.

#ifndef ESP32S3_SEC_PROVIDER_SELECT_H
#define ESP32S3_SEC_PROVIDER_SELECT_H

#if defined(ESP32S3_SEC_PROVIDER_STUB) && defined(ESP32S3_SEC_PROVIDER_REAL)
#error "ESP32S3_SEC_PROVIDER_STUB and ESP32S3_SEC_PROVIDER_REAL are mutually exclusive"
#endif

#if !defined(ESP32S3_SEC_PROVIDER_STUB) && !defined(ESP32S3_SEC_PROVIDER_REAL)
#error "select exactly one provider: ESP32S3_SEC_PROVIDER_STUB or ESP32S3_SEC_PROVIDER_REAL"
#endif

#endif
