/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MSU_NATIVE_LEGACY_RAW_OWNER_H
#define MSU_NATIVE_LEGACY_RAW_OWNER_H
#include <linux/kallsyms.h>
#include <linux/module.h>
#if !defined(MSU_LEGACY_RAW_OWNER) || MSU_LEGACY_RAW_OWNER != 1
#error "raw owner TU requires MSU_LEGACY_RAW_OWNER=1"
#endif
#define MSU_RAW_OWNER_SHAPE_MAGIC 0x4f57524dU
#define MSU_RAW_OWNER_SHAPE_SCHEMA 1U
/* Producer patches the final retained ELF mapping, independently from PT_LOAD.
 * The executable interval includes its real executable alignment padding. */
struct msu_legacy_raw_shape {
    u32 magic, schema, bytes, kernel_bytes;
    u32 mapping_bytes, text_offset, text_bytes, reserved;
};
_Static_assert(sizeof(struct msu_legacy_raw_shape) == 32, "raw owner shape ABI");
extern const volatile struct msu_legacy_raw_shape msu_legacy_raw_shape;
struct msu_legacy_raw_image {
    const void *kernel_base;
    unsigned long kernel_bytes;
    void *memory_base;
    unsigned long memory_bytes, text_offset, text_bytes;
    u64 generation;
};
extern struct module msu_legacy_raw_module;
int msu_legacy_raw_publish(const struct msu_legacy_raw_image *image);
int msu_legacy_raw_publish_mapping(const void *kernel, void *memory,
    unsigned long bytes, u64 generation);
int msu_legacy_raw_ready(void);
bool msu_legacy_raw_text(const void *first, unsigned long bytes);
int msu_legacy_raw_bootstrap_lookup(typeof(&kallsyms_lookup_name) *result);
unsigned long msu_legacy_raw_lookup(typeof(&kallsyms_lookup_name) lookup,
    const char *name);
int msu_legacy_raw_lookup_size_offset(unsigned long address,
    unsigned long *bytes, unsigned long *offset);
int msu_legacy_raw_resolve_entry(typeof(&kallsyms_lookup_name) lookup,
    const char *name, unsigned long *result);
/* Closing blocks fresh dispatch; the existing boot-slot/users/drain contract
 * retains all in-flight callbacks until their original discard stages finish.
 * Only the outside loader frees the mapping after withdraw returns. */
int msu_legacy_raw_begin_close(u64 generation);
int msu_legacy_raw_withdraw(u64 generation);
#endif
