// SPDX-License-Identifier: GPL-3.0-only
#ifndef MAPLESU_MANAGER_KSU_COMPAT_H
#define MAPLESU_MANAGER_KSU_COMPAT_H
#include <linux/types.h>

/* Read-only KernelSU compatibility queries used by Zygisk Next and UAPI 7 modules. */
#define MSU_KSU_COMPAT_VERSION 32704U
#define MSU_KSU_COMPAT_UAPI_VERSION 7U
#define MSU_KSU_COMPAT_FLAG_LKM (1U << 0)
#define MSU_KSU_COMPAT_GET_INFO 0x80104b02U
#define MSU_KSU_COMPAT_GET_INFO_LEGACY 0x80004b02U
#define MSU_KSU_COMPAT_REPORT_EVENT 0x40004b03U
#define MSU_KSU_COMPAT_CHECK_SAFEMODE 0x80004b05U
#define MSU_KSU_COMPAT_UID_GRANTED_ROOT 0xc0004b08U
#define MSU_KSU_COMPAT_UID_SHOULD_UMOUNT 0xc0004b09U
#define MSU_KSU_COMPAT_GET_MANAGER_APPID 0x80004b0aU
#define MSU_KSU_COMPAT_GET_FEATURE 0xc0004b0dU
#define MSU_KSU_COMPAT_ADD_TRY_UMOUNT 0x40004b12U
#define MSU_KSU_COMPAT_GET_UID_POLICY_SNAPSHOT 0xc0204b18U
#define MSU_KSU_COMPAT_GET_UID_POLICY_EVENT_FD 0x40104b19U
#define MSU_KSU_COMPAT_INVALID_APPID (~0U)
struct msu_ksu_compat_info { u32 version, flags, features, uapi_version; };
struct msu_ksu_compat_report_event { u32 event; };
struct msu_ksu_compat_add_try_umount { __aligned_u64 arg; u32 flags; u8 mode; };
struct msu_ksu_compat_uid { u32 uid; u8 value, reserved[3]; };
struct msu_ksu_compat_safemode { u8 in_safe_mode; };
struct msu_ksu_compat_feature { u32 feature_id; u64 value; u8 supported; };
struct msu_ksu_compat_uid_policy {
    u32 uid;
    u8 allow_su, umount_modules;
    u16 reserved;
};
struct msu_ksu_compat_uid_policy_snapshot {
    __aligned_u64 entries, generation;
    u32 capacity, count, manager_appid;
    u8 default_umount_modules, reserved[3];
};
struct msu_ksu_compat_uid_policy_event_fd {
    __aligned_u64 generation;
    u32 flags, reserved;
};
struct msu_ksu_compat_uid_policy_event {
    __aligned_u64 generation;
};
struct pt_regs;
struct msu_resident_slot;
int msu_ksu_compat_bind_boot_resident(const struct msu_resident_slot *slot,
    const void *memory, u64 allocation_bytes);
int msu_ksu_compat_open(void);
/* Close admission before host teardown. Idle descriptors own no registry or
 * grant reference; resident retirement waits for their real final release. */
int msu_ksu_compat_close(void);
u64 msu_ksu_compat_uid_policy_generation(void);
void msu_ksu_compat_uid_policy_notify(void);
/* False leaves the original syscall and all arguments unchanged. */
bool msu_ksu_compat_reboot(const struct pt_regs *regs, long *result);
#define MSU_KSU_COMPAT_LAYOUT_WORDS 21U
extern const u32 msu_ksu_compat_layout[MSU_KSU_COMPAT_LAYOUT_WORDS];
#endif
