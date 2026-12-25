// SPDX-License-Identifier: GPL-3.0-only
/* Unlinked compiler facts for the complete by-value OEM workqueue closure. */
#include <linux/compiler.h>
#include <linux/srcu.h>
#include <linux/user_namespace.h>
#include <linux/workqueue.h>

static struct work_struct msu_work_layout_work __used;
static struct delayed_work msu_work_layout_delayed __used;
static struct user_namespace msu_work_layout_user_ns __used;
static struct srcu_struct msu_work_layout_srcu __used;
