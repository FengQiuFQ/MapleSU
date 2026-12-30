#ifndef __KSU_H_UID_OBSERVER
#define __KSU_H_UID_OBSERVER

#include <linux/types.h>
#ifdef CONFIG_KSU_DISABLE_MANAGER
static inline void ksu_throne_tracker_init()
{
}

static inline void ksu_throne_tracker_exit()
{
}

static inline void track_throne(bool prune_only)
{
    (void)prune_only;
}

static inline void ksu_throne_mark_dirty(void)
{
}

static inline bool ksu_throne_need_lazy_scan(void)
{
    return false;
}
#else
void ksu_throne_tracker_init();

void ksu_throne_tracker_exit();

void track_throne(bool prune_only);

void ksu_throne_mark_dirty(void);

bool ksu_throne_need_lazy_scan(void);
#endif

#endif
