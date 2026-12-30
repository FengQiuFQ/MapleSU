#ifndef __KSU_H_MANAGER_OBSERVER
#define __KSU_H_MANAGER_OBSERVER

#include <linux/types.h>

#ifdef CONFIG_KSU_DISABLE_MANAGER
static inline int ksu_observer_init(void)
{
    return 0;
}

static inline void ksu_observer_exit(void)
{
}

static inline bool ksu_observer_ensure_watch(void)
{
    return true;
}

static inline bool ksu_observer_is_watching(void)
{
    return true;
}
#else
int ksu_observer_init(void);
void ksu_observer_exit(void);
bool ksu_observer_ensure_watch(void);
bool ksu_observer_is_watching(void);
#endif

#endif // __KSU_H_MANAGER_OBSERVER
