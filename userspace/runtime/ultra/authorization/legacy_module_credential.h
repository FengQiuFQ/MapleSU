// SPDX-License-Identifier: GPL-3.0-only
#ifndef MAPLESU_LEGACY_MODULE_CREDENTIAL_H
#define MAPLESU_LEGACY_MODULE_CREDENTIAL_H

#include "request_protocol.h"

/* Private operation on an already authenticated management session. */
#define MAPLESU_REQUEST_LEGACY_MODULE_CREDENTIAL 32u
#define MAPLESU_LEGACY_MODULE_CREDENTIAL_SCHEMA 1u
#define MAPLESU_LEGACY_MODULE_CREDENTIAL_BYTES 64u
#define MAPLESU_LEGACY_MODULE_KEY_BYTES 48u

typedef struct maplesu_legacy_module_credential_v3 {
    uint32_t schema;
    uint32_t bytes;
    char credential[MAPLESU_LEGACY_MODULE_KEY_BYTES + 1u];
    uint8_t reserved[7];
} maplesu_legacy_module_credential_v3;

#ifdef __cplusplus
static_assert(sizeof(maplesu_legacy_module_credential_v3) ==
    MAPLESU_LEGACY_MODULE_CREDENTIAL_BYTES, "legacy credential wire size");
#else
_Static_assert(sizeof(maplesu_legacy_module_credential_v3) ==
    MAPLESU_LEGACY_MODULE_CREDENTIAL_BYTES, "legacy credential wire size");
#endif

#endif
