// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
int msu_bridge_variant_present(const unsigned char *module, size_t bytes);
int msu_bridge_variant_select(unsigned char *module, size_t *bytes,
    const unsigned char *btf, size_t btf_bytes);
int msu_load_bridge_layout(unsigned char *module, size_t *bytes);
#ifdef __cplusplus
}
#endif
