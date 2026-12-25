// SPDX-License-Identifier: GPL-3.0-only
#include <linux/errno.h>
#include <linux/irqflags.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/preempt.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "native_legacy_raw_owner.h"
#include <linux/cfi.h>
/* Emitted from this input Image by the producer; no fallback addresses. */
struct msu_raw_target_word { unsigned long offset; u32 word; };
struct msu_raw_symbol_binding {
    const char *logical, *body_name, *canonical_name;
    unsigned long body_offset, canonical_offset;
};
#include "raw_owner_target.h"

/* These regular direct-call aliases are bound by the image-facts producer.
 * They are never installed as an indirect CFI function pointer. */
extern void msu_raw_target_mod_tree_insert(struct mod_tree_node *node);
extern void msu_raw_target_mod_tree_remove(struct module *owner);
extern struct module *msu_raw_target_module_address(unsigned long address);
extern unsigned long msu_raw_target_lookup_name(const char *name);
extern int msu_raw_target_lookup_size_offset(unsigned long address,
    unsigned long *bytes, unsigned long *offset);
const volatile struct msu_legacy_raw_shape msu_legacy_raw_shape
    __attribute__((section(".msu.raw.owner.shape"), used, aligned(4))) = {
    MSU_RAW_OWNER_SHAPE_MAGIC, MSU_RAW_OWNER_SHAPE_SCHEMA,
    sizeof(struct msu_legacy_raw_shape), 0, 0, 0, 0, 0,
};

struct msu_raw_mod_tree {
    struct latch_tree_root root;
    unsigned long minimum, maximum;
};
extern struct msu_raw_mod_tree msu_raw_target_mod_tree;

_Static_assert(sizeof(struct mutex) == MSU_RAW_TARGET_MUTEX_BYTES, "IMG mutex allocation width");
_Static_assert(__alignof__(struct mutex) == MSU_RAW_TARGET_MUTEX_ALIGNMENT,
    "IMG mutex allocation alignment");
#define MSU_RAW_FIELD(member, value) \
    _Static_assert(offsetof(struct module, member) == (value), "raw owner field " #member)
MSU_RAW_FIELD(state, MSU_RAW_TARGET_STATE);
MSU_RAW_FIELD(list, MSU_RAW_TARGET_LIST);
MSU_RAW_FIELD(name, MSU_RAW_TARGET_NAME);
MSU_RAW_FIELD(cfi_check, MSU_RAW_TARGET_CHECKER);
MSU_RAW_FIELD(core_layout.base, MSU_RAW_TARGET_CORE_BASE);
MSU_RAW_FIELD(core_layout.size, MSU_RAW_TARGET_CORE_SIZE);
MSU_RAW_FIELD(core_layout.text_size, MSU_RAW_TARGET_CORE_TEXT);
MSU_RAW_FIELD(core_layout.mtn.mod, MSU_RAW_TARGET_CORE_MTN);
MSU_RAW_FIELD(core_layout.mtn.node.node[0], MSU_RAW_TARGET_CORE_RB0);
MSU_RAW_FIELD(core_layout.mtn.node.node[1], MSU_RAW_TARGET_CORE_RB1);
MSU_RAW_FIELD(init_layout.base, MSU_RAW_TARGET_INIT_BASE);
MSU_RAW_FIELD(init_layout.size, MSU_RAW_TARGET_INIT_SIZE);
MSU_RAW_FIELD(init_layout.mtn.mod, MSU_RAW_TARGET_INIT_MTN);
MSU_RAW_FIELD(kallsyms, MSU_RAW_TARGET_KALLSYMS);
MSU_RAW_FIELD(refcnt, MSU_RAW_TARGET_REFCNT);
MSU_RAW_FIELD(num_exentries, MSU_RAW_TARGET_EXTABLE_COUNT);
MSU_RAW_FIELD(extable, MSU_RAW_TARGET_EXTABLE);
MSU_RAW_FIELD(jump_entries, MSU_RAW_TARGET_JUMP_ENTRIES);
MSU_RAW_FIELD(num_jump_entries, MSU_RAW_TARGET_JUMP_COUNT);
_Static_assert(offsetof(struct mod_kallsyms, symtab) == 0, "raw symbol descriptor");
_Static_assert(offsetof(struct mod_kallsyms, num_symtab) == 8, "raw symbol count");
_Static_assert(offsetof(struct mod_kallsyms, strtab) == 16, "raw string descriptor");
_Static_assert(MODULE_STATE_LIVE == 0 && MODULE_STATE_COMING == 1 &&
    MODULE_STATE_GOING == 2 && MODULE_STATE_UNFORMED == 3, "raw target states");
_Static_assert(offsetof(struct msu_raw_mod_tree, minimum) == MSU_RAW_TARGET_TREE_MIN,
    "raw target module tree minimum");
_Static_assert(offsetof(struct msu_raw_mod_tree, maximum) == MSU_RAW_TARGET_TREE_MAX,
    "raw target module tree maximum");
_Static_assert(sizeof(Elf_Sym) == 24, "raw owner ELF64 symbols");

enum msu_raw_owner_state { MSU_RAW_EMPTY, MSU_RAW_LIVE, MSU_RAW_CLOSING, MSU_RAW_DETACHED };
static DEFINE_MUTEX(msu_raw_owner_lock);
struct module msu_legacy_raw_module;
static struct msu_legacy_raw_image msu_raw_image;
static enum msu_raw_owner_state msu_raw_state;
/* The actual IMG count<2 path returns no symbol. It still dereferences the
 * descriptor itself, so a null mod->kallsyms would fault during stack lookup.
 * No invented ELF function or callback is supplied as a symbol self-test. */
static struct mod_kallsyms msu_raw_empty_kallsyms;

static bool msu_raw_sleepable(void)
{
    return in_task() && !in_atomic() && !irqs_disabled();
}

static bool msu_raw_contains(unsigned long base, unsigned long size,
    unsigned long address, unsigned long bytes)
{
    return bytes && address >= base && address - base < size &&
        bytes <= size - (address - base);
}

static bool msu_raw_same_image(const struct msu_legacy_raw_image *image)
{
    return image->kernel_base == msu_raw_image.kernel_base &&
        image->kernel_bytes == msu_raw_image.kernel_bytes &&
        image->memory_base == msu_raw_image.memory_base &&
        image->memory_bytes == msu_raw_image.memory_bytes &&
        image->text_offset == msu_raw_image.text_offset &&
        image->text_bytes == msu_raw_image.text_bytes && image->generation == msu_raw_image.generation;
}

static int msu_raw_read_word(unsigned long at, u32 *word)
{
    return probe_kernel_read(word, (const void *)at, sizeof(*word));
}

static int msu_raw_validate_image(const struct msu_legacy_raw_image *image)
{
    unsigned long base, kernel, checker = (unsigned long)__cfi_check;
    unsigned int i;
    u32 word;
    if (!image || !image->kernel_base || !image->memory_base || !image->generation)
        return -EINVAL;
    base = (unsigned long)image->memory_base;
    kernel = (unsigned long)image->kernel_base;
    if ((base & 4095) || image->kernel_bytes != MSU_RAW_TARGET_KERNEL_BYTES ||
        image->kernel_bytes > ~0UL - kernel || !image->memory_bytes ||
        image->memory_bytes > UINT_MAX || image->memory_bytes > ~0UL - base ||
        !image->text_bytes || (image->text_offset & 4095) ||
        image->text_offset > image->memory_bytes ||
        image->text_bytes > image->memory_bytes - image->text_offset ||
        (base < kernel + image->kernel_bytes && kernel < base + image->memory_bytes) ||
        !msu_raw_contains(base, image->memory_bytes, (unsigned long)&msu_legacy_raw_module,
                          sizeof(msu_legacy_raw_module)) ||
        ((unsigned long)&msu_legacy_raw_module < base + image->text_offset + image->text_bytes &&
            base + image->text_offset < (unsigned long)&msu_legacy_raw_module +
                sizeof(msu_legacy_raw_module)) ||
        (checker & 4095) || !msu_raw_contains(base + image->text_offset,
            image->text_bytes, checker, 4))
        return -ERANGE;
    /* Derived stable instruction words bind the runtime base. The complete
     * image SHA and full function hashes remain an offline producer contract. */
    for (i = 0; i < ARRAY_SIZE(msu_raw_target_words); ++i) {
        if (msu_raw_read_word(kernel + msu_raw_target_words[i].offset, &word))
            return -EFAULT;
        if (word != msu_raw_target_words[i].word) return -ESTALE;
    }
    return 0;
}

static bool msu_raw_tree_overlap(unsigned long first, unsigned long bytes)
{
    struct rb_node *node;
    struct module_layout *layout;
    unsigned long at, size;
    /* Serialized by the actual module_mutex. Inspect an entire stable tree,
     * including owners not present on the ordinary module-loader list. */
    for (node = rb_first(&msu_raw_target_mod_tree.root.tree[0]); node; node = rb_next(node)) {
        layout = container_of(node, struct module_layout, mtn.node.node[0]);
        at = (unsigned long)layout->base;
        size = layout->size;
        if (size && (size > ~0UL - at || (first < at + size && at < first + bytes)))
            return true;
    }
    return false;
}

int msu_legacy_raw_publish(const struct msu_legacy_raw_image *image)
{
    struct module *owner = &msu_legacy_raw_module;
    unsigned long first, last, minimum, maximum;
    int error;
    if (!msu_raw_sleepable()) return -EWOULDBLOCK;
    error = msu_raw_validate_image(image);
    if (error) return error;
    mutex_lock(&msu_raw_owner_lock);
    if (msu_raw_state != MSU_RAW_EMPTY) {
        error = msu_raw_same_image(image) && msu_raw_state == MSU_RAW_LIVE ? -EALREADY : -ESTALE;
        goto out;
    }
    first = (unsigned long)image->memory_base + image->text_offset;
    last = first + image->text_bytes;
    memset(owner, 0, sizeof(*owner));
    owner->state = MODULE_STATE_COMING;
    strlcpy(owner->name, "maplesu_raw_cfi", sizeof(owner->name));
    INIT_LIST_HEAD(&owner->list);
    atomic_set(&owner->refcnt, 1); /* real base reference; never a borrowed module */
    owner->core_layout.base = (void *)first;
    owner->core_layout.size = image->text_bytes;
    owner->core_layout.text_size = image->text_bytes;
    owner->core_layout.ro_size = image->text_bytes;
    owner->core_layout.ro_after_init_size = image->text_bytes;
    owner->core_layout.mtn.mod = owner;
    owner->init_layout.mtn.mod = owner;
    owner->cfi_check = __cfi_check;
    owner->kallsyms = &msu_raw_empty_kallsyms;
    mutex_lock(&module_mutex);
    if (msu_raw_tree_overlap(first, image->text_bytes)) {
        mutex_unlock(&module_mutex);
        error = -EEXIST;
        goto clear;
    }
    /* Bounds are monotonic, as in the actual kernel module path. Removing an
     * owner never restores a stale snapshot over another module's range. */
    minimum = min(READ_ONCE(msu_raw_target_mod_tree.minimum), first);
    maximum = max(READ_ONCE(msu_raw_target_mod_tree.maximum), last);
    WRITE_ONCE(msu_raw_target_mod_tree.minimum, minimum);
    WRITE_ONCE(msu_raw_target_mod_tree.maximum, maximum);
    msu_raw_target_mod_tree_insert(&owner->core_layout.mtn);
    if (msu_raw_target_module_address(first) != owner ||
        msu_raw_target_module_address(last - 1) != owner) {
        msu_raw_target_mod_tree_remove(owner);
        mutex_unlock(&module_mutex);
        synchronize_rcu();
        error = -ESTALE;
        goto clear;
    }
    mutex_unlock(&module_mutex);
    /* Native API is void: its allocation/RO/RCU behavior is preserved. No
     * fabricated integer acknowledgement is introduced. Persistent tree
     * discovery remains valid if a later shadow resize drops an entry. */
    cfi_module_add(owner, minimum, maximum);
    msu_raw_image = *image;
    WRITE_ONCE(owner->state, MODULE_STATE_LIVE);
    smp_store_release(&msu_raw_state, MSU_RAW_LIVE);
    error = 0;
    goto out;
clear:
    memset(owner, 0, sizeof(*owner));
out:
    mutex_unlock(&msu_raw_owner_lock);
    return error;
}

int msu_legacy_raw_ready(void)
{
    return smp_load_acquire(&msu_raw_state) == MSU_RAW_LIVE ? 0 : -EAGAIN;
}

static bool msu_raw_owned(void)
{
    enum msu_raw_owner_state state = smp_load_acquire(&msu_raw_state);
    return state == MSU_RAW_LIVE || state == MSU_RAW_CLOSING;
}

bool msu_legacy_raw_text(const void *first, unsigned long bytes)
{
    return msu_raw_owned() && msu_raw_contains((unsigned long)msu_raw_image.memory_base +
        msu_raw_image.text_offset, msu_raw_image.text_bytes, (unsigned long)first, bytes);
}

int msu_legacy_raw_publish_mapping(const void *kernel, void *memory,
    unsigned long bytes, u64 generation)
{
    struct msu_legacy_raw_shape shape;
    struct msu_legacy_raw_image image;
    /* Explicit runtime loads survive ThinLTO and producer post-link patching. */
    shape.magic = READ_ONCE(msu_legacy_raw_shape.magic);
    shape.schema = READ_ONCE(msu_legacy_raw_shape.schema);
    shape.bytes = READ_ONCE(msu_legacy_raw_shape.bytes);
    shape.kernel_bytes = READ_ONCE(msu_legacy_raw_shape.kernel_bytes);
    shape.mapping_bytes = READ_ONCE(msu_legacy_raw_shape.mapping_bytes);
    shape.text_offset = READ_ONCE(msu_legacy_raw_shape.text_offset);
    shape.text_bytes = READ_ONCE(msu_legacy_raw_shape.text_bytes);
    shape.reserved = READ_ONCE(msu_legacy_raw_shape.reserved);
    if (shape.magic != MSU_RAW_OWNER_SHAPE_MAGIC ||
        shape.schema != MSU_RAW_OWNER_SHAPE_SCHEMA || shape.bytes != sizeof(shape) ||
        shape.reserved || shape.kernel_bytes != MSU_RAW_TARGET_KERNEL_BYTES ||
        shape.mapping_bytes != bytes) return -EPROTO;
    image.kernel_base = kernel;
    image.kernel_bytes = shape.kernel_bytes;
    image.memory_base = memory;
    image.memory_bytes = bytes;
    image.text_offset = shape.text_offset;
    image.text_bytes = shape.text_bytes;
    image.generation = generation;
    return msu_legacy_raw_publish(&image);
}

static const struct msu_raw_symbol_binding *msu_raw_binding(const char *name)
{
    unsigned int i;
    for (i = 0; i < ARRAY_SIZE(msu_raw_symbol_bindings); ++i)
        if (!strcmp(name, msu_raw_symbol_bindings[i].logical)) return &msu_raw_symbol_bindings[i];
    return NULL;
}

unsigned long msu_legacy_raw_lookup(typeof(&kallsyms_lookup_name) lookup, const char *name)
{
    const struct msu_raw_symbol_binding *binding;
    if (!lookup || !name || !msu_raw_owned()) return 0;
    binding = msu_raw_binding(name);
    return lookup(binding ? binding->body_name : name);
}

int msu_legacy_raw_resolve_entry(typeof(&kallsyms_lookup_name) lookup,
    const char *name, unsigned long *result)
{
    const struct msu_raw_symbol_binding *binding;
    char canonical[KSYM_NAME_LEN];
    unsigned long entry, body, branch, target;
    long displacement;
    u32 word;
    int length;
    if (!lookup || !name || !*name || !result) return -EINVAL;
    *result = 0;
    if (!msu_raw_owned()) return -ESHUTDOWN;
    binding = msu_raw_binding(name);
    if (binding) {
        entry = lookup(binding->canonical_name);
        body = lookup(binding->body_name);
        if (entry != (unsigned long)msu_raw_image.kernel_base + binding->canonical_offset ||
            body != (unsigned long)msu_raw_image.kernel_base + binding->body_offset)
            return -ESTALE;
    } else {
        length = snprintf(canonical, sizeof(canonical), "%s.cfi_jt", name);
        if (length <= 0 || (size_t)length >= sizeof(canonical)) return -ENAMETOOLONG;
        entry = lookup(canonical);
        body = lookup(name);
        if (!entry || !body) return -ENOENT;
    }
    branch = entry;
    if ((entry & 3) || !msu_raw_contains((unsigned long)msu_raw_image.kernel_base,
            msu_raw_image.kernel_bytes, entry, 8)) return -ERANGE;
    if (msu_raw_read_word(branch, &word)) return -EFAULT;
    if (word == 0xd503245fU || word == 0xd50324dfU) {
        branch += 4;
        if (msu_raw_read_word(branch, &word)) return -EFAULT;
    }
    if ((word & 0xfc000000U) != 0x14000000U) return -EOPNOTSUPP;
    displacement = (s32)((word & 0x03ffffffU) << 6) >> 4;
    if ((displacement < 0 && branch < (unsigned long)-displacement) ||
        (displacement >= 0 && branch > ~0UL - displacement)) return -EOVERFLOW;
    target = branch + displacement;
    if (target != body || !msu_raw_contains((unsigned long)msu_raw_image.kernel_base,
            msu_raw_image.kernel_bytes, target, 4)) return -ESTALE;
    *result = entry; /* typed caller retains the real compiler CFI check */
    return 0;
}

/* The IMG has no canonical kallsyms_lookup_name/size entry. Its bodies are
 * direct import aliases. This local callback has the real compiler CFI type. */
static noinline unsigned long msu_raw_lookup_entry(const char *name)
{
    const struct msu_raw_symbol_binding *binding;
    if (!name || !msu_raw_owned()) return 0;
    binding = msu_raw_binding(name);
    return msu_raw_target_lookup_name(binding ? binding->body_name : name);
}
_Static_assert(__builtin_types_compatible_p(typeof(&msu_raw_lookup_entry),
    typeof(&kallsyms_lookup_name)), "raw lookup forwarding ABI");

int msu_legacy_raw_lookup_size_offset(unsigned long address,
    unsigned long *bytes, unsigned long *offset)
{
    if (!msu_raw_owned() || !bytes || !offset) return 0;
    return msu_raw_target_lookup_size_offset(address, bytes, offset);
}
_Static_assert(__builtin_types_compatible_p(typeof(&msu_legacy_raw_lookup_size_offset),
    typeof(&kallsyms_lookup_size_offset)), "raw size forwarding ABI");

int msu_legacy_raw_bootstrap_lookup(typeof(&kallsyms_lookup_name) *result)
{
    unsigned long body;
    int error;
    if (!result) return -EINVAL;
    *result = NULL;
    if (!msu_raw_sleepable()) return -EWOULDBLOCK;
    error = msu_legacy_raw_ready();
    if (error) return error;
    body = msu_raw_lookup_entry("kallsyms_lookup_name");
    if (body != (unsigned long)msu_raw_image.kernel_base + MSU_RAW_TARGET_LOOKUP_NAME_OFFSET)
        return -ESTALE;
    *result = msu_raw_lookup_entry;
    return 0;
}

int msu_legacy_raw_begin_close(u64 generation)
{
    int error = 0;
    if (!msu_raw_sleepable()) return -EWOULDBLOCK;
    mutex_lock(&msu_raw_owner_lock);
    if (!generation || generation != msu_raw_image.generation) error = -ESTALE;
    else if (msu_raw_state == MSU_RAW_LIVE) {
        WRITE_ONCE(msu_legacy_raw_module.state, MODULE_STATE_GOING);
        smp_store_release(&msu_raw_state, MSU_RAW_CLOSING);
    } else if (msu_raw_state != MSU_RAW_CLOSING && msu_raw_state != MSU_RAW_DETACHED)
        error = -EAGAIN;
    mutex_unlock(&msu_raw_owner_lock);
    return error;
}

int msu_legacy_raw_withdraw(u64 generation)
{
    unsigned long minimum, maximum;
    int error = 0;
    if (!msu_raw_sleepable()) return -EWOULDBLOCK;
    mutex_lock(&msu_raw_owner_lock);
    if (!generation || generation != msu_raw_image.generation) { error = -ESTALE; goto out; }
    if (msu_raw_state == MSU_RAW_DETACHED) goto out;
    if (msu_raw_state != MSU_RAW_CLOSING) { error = -EBUSY; goto out; }
    /* Consume the base reference atomically. A racing try_module_get that
     * observed LIVE before close must either increment first (retry later),
     * or observe zero through atomic_inc_not_zero and fail. A read followed
     * by atomic_set would lose that reference and free a live owner. */
    if (atomic_cmpxchg(&msu_legacy_raw_module.refcnt, 1, 0) != 1) {
        error = -EINPROGRESS;
        goto out;
    }
    mutex_lock(&module_mutex);
    msu_raw_target_mod_tree_remove(&msu_legacy_raw_module);
    minimum = READ_ONCE(msu_raw_target_mod_tree.minimum);
    maximum = READ_ONCE(msu_raw_target_mod_tree.maximum);
    synchronize_rcu();
    mutex_unlock(&module_mutex);
    cfi_module_remove(&msu_legacy_raw_module, minimum, maximum);
    smp_store_release(&msu_raw_state, MSU_RAW_DETACHED);
out:
    mutex_unlock(&msu_raw_owner_lock);
    return error;
}
