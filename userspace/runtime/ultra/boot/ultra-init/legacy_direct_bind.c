// SPDX-License-Identifier: GPL-3.0-or-later
#include "legacy_direct_bind.h"
#include <elf.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static const char direct_prefix[] = "msu_direct_target_";
static const char module_sig_trailer[] = "~Module signature appended~\n";

static int inside(size_t total, uint64_t at, uint64_t bytes)
{
    return at <= total && bytes <= total - at;
}

static int has_module_signature(const unsigned char *module, size_t bytes)
{
    const size_t trailer_len = sizeof(module_sig_trailer) - 1;
    return bytes >= trailer_len &&
        !memcmp(module + bytes - trailer_len, module_sig_trailer, trailer_len);
}

static int parse_elf_header(const unsigned char *module, size_t bytes, Elf64_Ehdr *header)
{
    if (!module || bytes < sizeof(*header)) return -EINVAL;
    memcpy(header, module, sizeof(*header));
    if (memcmp(header->e_ident, ELFMAG, SELFMAG) ||
        header->e_ident[EI_CLASS] != ELFCLASS64 ||
        header->e_ident[EI_DATA] != ELFDATA2LSB ||
        header->e_ident[EI_VERSION] != EV_CURRENT ||
        header->e_type != ET_REL ||
        header->e_machine != EM_AARCH64 ||
        header->e_version != EV_CURRENT ||
        header->e_ehsize != sizeof(*header) ||
        header->e_shentsize != sizeof(Elf64_Shdr)) {
        return -EINVAL;
    }
    return 0;
}

static int section_at(const unsigned char *module, size_t bytes, const Elf64_Ehdr *header,
    size_t index, Elf64_Shdr *section)
{
    if (index >= header->e_shnum ||
        !inside(bytes, header->e_shoff, (uint64_t)header->e_shnum * sizeof(*section))) {
        return -EINVAL;
    }
    memcpy(section, module + header->e_shoff + index * sizeof(*section), sizeof(*section));
    return section->sh_type == SHT_NOBITS || inside(bytes, section->sh_offset, section->sh_size)
        ? 0 : -EINVAL;
}

static const char *string_at(const unsigned char *module, const Elf64_Shdr *strings, uint32_t at)
{
    if (at >= strings->sh_size) return NULL;
    const char *name = (const char *)module + strings->sh_offset + at;
    return memchr(name, 0, strings->sh_size - at) ? name : NULL;
}

static int ignored_undef_symbol(const char *name)
{
    return !name || !*name ||
        !strcmp(name, "__this_module") ||
        !strcmp(name, "_GLOBAL_OFFSET_TABLE_");
}

static int optional_zero_static_key(const char *name)
{
    return name && (!strcmp(name, "mem_alloc_profiling_key") ||
        !strcmp(name, "kasan_flag_enabled"));
}

static void neutralize_section(unsigned char *module, const Elf64_Ehdr *header, size_t index)
{
    Elf64_Shdr empty;
    memset(&empty, 0, sizeof(empty));
    memcpy(module + header->e_shoff + index * sizeof(empty), &empty, sizeof(empty));
}

/*
 * Align with KSU ksuinit: resolve all SHN_UNDEF kernel symbols in the module's
 * .symtab to SHN_ABS using /proc/kallsyms so the kernel module loader skips
 * missing/__versions CRC checks and CONFIG_MODULE_SIG_PROTECT export gates.
 *
 * Also strip module .BTF / .BTF.base sections so kernels with
 * CONFIG_DEBUG_INFO_BTF_MODULES=y and CONFIG_MODULE_ALLOW_BTF_MISMATCH=n never
 * reject the module when OEM struct sizes (e.g. task_struct) differ from DDK,
 * and bind compiled-out optional static keys (e.g. mem_alloc_profiling_key on
 * CONFIG_MEM_ALLOC_PROFILING=n OEM kernels) to zeroed module .bss.
 */
int msu_bind_legacy_direct(void *buffer, size_t bytes, msu_direct_resolver resolver, void *context)
{
    unsigned char *module = buffer;
    Elf64_Ehdr header;
    if (!module || bytes < sizeof(header)) return -EINVAL;
    if (has_module_signature(module, bytes)) return 0;
    if (parse_elf_header(module, bytes, &header)) return -EINVAL;

    Elf64_Shdr shnames = {0};
    const int has_shnames = !section_at(module, bytes, &header, header.e_shstrndx, &shnames) &&
        shnames.sh_type == SHT_STRTAB;

    Elf64_Shdr symtab = {0}, bss = {0};
    size_t symtab_count = 0, bss_index = 0;
    size_t codetag_name_offset = 0, rela_codetag_index = 0;
    for (size_t index = 1; index < header.e_shnum; ++index) {
        Elf64_Shdr section;
        if (section_at(module, bytes, &header, index, &section)) return -EINVAL;
        const char *sec_name = has_shnames ? string_at(module, &shnames, section.sh_name) : NULL;
        if (sec_name && (!strcmp(sec_name, ".BTF") || !strcmp(sec_name, ".BTF.base") ||
                !strcmp(sec_name, ".rela.BTF") || !strcmp(sec_name, ".rela.BTF.base"))) {
            neutralize_section(module, &header, index);
            continue;
        }
        if (sec_name && !strcmp(sec_name, ".bss") && section.sh_type == SHT_NOBITS && !bss_index) {
            bss = section;
            bss_index = index;
        } else if (sec_name && !strcmp(sec_name, ".codetag.alloc_tags")) {
            codetag_name_offset = (size_t)shnames.sh_offset + section.sh_name;
        } else if (sec_name && !strcmp(sec_name, ".rela.codetag.alloc_tags")) {
            rela_codetag_index = index;
        }
        if (section.sh_type == SHT_SYMTAB) {
            symtab = section;
            ++symtab_count;
        }
    }
    if (!symtab_count) return 0;
    if (symtab_count != 1 || symtab.sh_entsize != sizeof(Elf64_Sym) ||
        symtab.sh_size % sizeof(Elf64_Sym)) {
        return -EINVAL;
    }

    Elf64_Shdr strings;
    if (section_at(module, bytes, &header, symtab.sh_link, &strings) ||
        strings.sh_type != SHT_STRTAB) {
        return -EINVAL;
    }

    const size_t total_syms = symtab.sh_size / sizeof(Elf64_Sym);
    if (total_syms <= 1) return 0;
    if (!resolver) return -EINVAL;

    const char **requested = calloc(total_syms, sizeof(*requested));
    uint64_t *addresses = calloc(total_syms, sizeof(*addresses));
    size_t *sym_indexes = calloc(total_syms, sizeof(*sym_indexes));
    unsigned char *must_resolve = calloc(total_syms, sizeof(*must_resolve));
    if (!requested || !addresses || !sym_indexes || !must_resolve) {
        free(requested);
        free(addresses);
        free(sym_indexes);
        free(must_resolve);
        return -ENOMEM;
    }

    size_t count = 0;
    int error = 0;
    Elf64_Sym cancel_work_fallback = {0};
    int has_cancel_work_fallback = 0;
    const size_t prefix_len = sizeof(direct_prefix) - 1;
    for (size_t index = 1; index < total_syms; ++index) {
        Elf64_Sym symbol;
        memcpy(&symbol, module + symtab.sh_offset + index * sizeof(symbol), sizeof(symbol));
        const char *name = string_at(module, &strings, symbol.st_name);
        if (!name) { error = -EINVAL; break; }
        if (symbol.st_shndx != SHN_UNDEF) {
            if (!strcmp(name, "msu_cancel_work_fallback")) {
                cancel_work_fallback = symbol;
                has_cancel_work_fallback = 1;
            }
            continue;
        }
        if (ignored_undef_symbol(name)) continue;

        if (!strncmp(name, direct_prefix, prefix_len)) {
            const char *target = name + prefix_len;
            if (!*target) { error = -EINVAL; break; }
            requested[count] = target;
            must_resolve[count] = 1;
        } else {
            requested[count] = name;
            must_resolve[count] = 0;
        }
        sym_indexes[count] = index;
        ++count;
    }

    int bound_any = 0;
    int bss_dirty = 0;
    int disable_alloc_profiling = bss_index && (codetag_name_offset != 0 || rela_codetag_index != 0);
    if (!error && count > 0) {
        error = resolver(context, requested, addresses, count);
        if (error > 0) error = -EINVAL;
        if (!error) {
            for (size_t i = 0; i < count; ++i) {
                if (must_resolve[i] && (!addresses[i] || (addresses[i] & 3))) {
                    if (has_cancel_work_fallback && !strcmp(requested[i], "cancel_work")) {
                        continue;
                    }
                    error = -ENOENT;
                    break;
                }
            }
        }
        if (!error) {
            for (size_t i = 0; i < count; ++i) {
                const size_t sym_idx = sym_indexes[i];
                const int force_zero_profiling =
                    !must_resolve[i] && bss_index && !strcmp(requested[i], "mem_alloc_profiling_key");
                if (must_resolve[i] && (!addresses[i] || (addresses[i] & 3)) &&
                    has_cancel_work_fallback && !strcmp(requested[i], "cancel_work")) {
                    Elf64_Sym symbol;
                    memcpy(&symbol, module + symtab.sh_offset + sym_idx * sizeof(symbol), sizeof(symbol));
                    symbol.st_info = ELF64_ST_INFO(ELF64_ST_BIND(symbol.st_info), STT_FUNC);
                    symbol.st_shndx = cancel_work_fallback.st_shndx;
                    symbol.st_value = cancel_work_fallback.st_value;
                    symbol.st_size = cancel_work_fallback.st_size;
                    memcpy(module + symtab.sh_offset + sym_idx * sizeof(symbol), &symbol, sizeof(symbol));
                    bound_any = 1;
                } else if (addresses[i] && !force_zero_profiling) {
                    Elf64_Sym symbol;
                    memcpy(&symbol, module + symtab.sh_offset + sym_idx * sizeof(symbol), sizeof(symbol));
                    symbol.st_shndx = SHN_ABS;
                    symbol.st_value = addresses[i];
                    memcpy(module + symtab.sh_offset + sym_idx * sizeof(symbol), &symbol, sizeof(symbol));
                    bound_any = 1;
                } else if (!must_resolve[i] && bss_index && optional_zero_static_key(requested[i])) {
                    const uint64_t aligned = (bss.sh_size + 15ULL) & ~15ULL;
                    Elf64_Sym symbol;
                    memcpy(&symbol, module + symtab.sh_offset + sym_idx * sizeof(symbol), sizeof(symbol));
                    symbol.st_info = ELF64_ST_INFO(ELF64_ST_BIND(symbol.st_info), STT_OBJECT);
                    symbol.st_shndx = (uint16_t)bss_index;
                    symbol.st_value = aligned;
                    symbol.st_size = 16ULL;
                    memcpy(module + symtab.sh_offset + sym_idx * sizeof(symbol), &symbol, sizeof(symbol));
                    bss.sh_size = aligned + 16ULL;
                    if (bss.sh_addralign < 16ULL) bss.sh_addralign = 16ULL;
                    bss_dirty = 1;
                    bound_any = 1;
                    if (!strcmp(requested[i], "mem_alloc_profiling_key")) {
                        disable_alloc_profiling = 1;
                    }
                }
            }
        }
    }

    if (!error && bss_dirty) {
        memcpy(module + header.e_shoff + bss_index * sizeof(bss), &bss, sizeof(bss));
    }
    if (!error && disable_alloc_profiling) {
        /*
         * Keep .codetag.alloc_tags allocated (SHF_ALLOC | SHF_WRITE) so PC-relative
         * ADRP/ADD relocations in .rela.text / .rela.init.text referencing local
         * _alloc_tag symbols resolve within the module's ±4 GiB window instead of
         * overflowing against sh_addr == 0 (-ENOEXEC). Rename the section in-place
         * and drop only .rela.codetag.alloc_tags so codetag_load_module ignores it.
         */
        if (codetag_name_offset && inside(bytes, codetag_name_offset, 19)) {
            module[codetag_name_offset + 18] = '0';
        }
        if (rela_codetag_index) neutralize_section(module, &header, rela_codetag_index);
    }

    free(requested);
    free(addresses);
    free(sym_indexes);
    free(must_resolve);
    return error ? error : bound_any;
}

struct msu_modinfo_location {
    Elf64_Shdr section;
    size_t header_offset, magic_offset, magic_bytes;
};

static int component_modinfo(const unsigned char *module, size_t bytes, struct msu_modinfo_location *result)
{
    if (!module || bytes < sizeof(Elf64_Ehdr)) return -EINVAL;
    if (has_module_signature(module, bytes)) return 0;
    Elf64_Ehdr header;
    if (parse_elf_header(module, bytes, &header)) return -EINVAL;
    Elf64_Shdr names;
    if (section_at(module, bytes, &header, header.e_shstrndx, &names) || names.sh_type != SHT_STRTAB) {
        return -EINVAL;
    }
    struct msu_modinfo_location location = {0};
    unsigned int found = 0;
    for (size_t index = 1; index < header.e_shnum; ++index) {
        Elf64_Shdr section;
        if (section_at(module, bytes, &header, index, &section)) return -EINVAL;
        const char *name = string_at(module, &names, section.sh_name);
        if (!name) return -EINVAL;
        if (strcmp(name, ".modinfo")) continue;
        if (found++ || section.sh_type != SHT_PROGBITS) return -EINVAL;
        location.section = section;
        location.header_offset = header.e_shoff + index * sizeof(section);
    }
    if (!found) return 0;
    unsigned int magic = 0;
    for (size_t at = 0; at < location.section.sh_size;) {
        const char *entry = (const char *)module + location.section.sh_offset + at;
        const char *end = memchr(entry, 0, location.section.sh_size - at);
        if (!end) return -EINVAL;
        const size_t count = (size_t)(end - entry);
        if (count >= 9 && !memcmp(entry, "vermagic=", 9)) {
            if (!magic) {
                location.magic_offset = at + 9;
                location.magic_bytes = count - 9;
            }
            ++magic;
        }
        at += count + 1;
    }
    if (!magic) return 0;
    if (!location.magic_bytes || location.magic_bytes > 255) return -EINVAL;
    *result = location;
    return 1;
}

int msu_component_vermagic(const void *module, size_t bytes, char *magic, size_t capacity)
{
    struct msu_modinfo_location location;
    const int found = component_modinfo(module, bytes, &location);
    if (found <= 0) return found;
    if (!magic || capacity <= location.magic_bytes) return -ENOSPC;
    memcpy(magic, (const unsigned char *)module + location.section.sh_offset + location.magic_offset,
           location.magic_bytes + 1);
    return 1;
}

int msu_required_vermagic(const char *record, size_t bytes, const char *current, char *required, size_t capacity)
{
    static const char prefix[] = "version magic '";
    static const char separator[] = "' should be '";
    if (!record || !required || !capacity || bytes > 65536) return -EINVAL;

    const char *header_end = memchr(record, ';', bytes);
    const char *msg = header_end ? header_end + 1 : record;
    size_t msg_len = bytes - (size_t)(msg - record);

    const size_t prefix_len = sizeof(prefix) - 1;
    const size_t sep_len = sizeof(separator) - 1;
    const char *found_prefix = memmem(msg, msg_len, prefix, prefix_len);
    if (!found_prefix) return 0;

    const char *after_prefix = found_prefix + prefix_len;
    const size_t after_prefix_len = msg_len - (size_t)(after_prefix - msg);
    const char *found_sep = memmem(after_prefix, after_prefix_len, separator, sep_len);
    if (!found_sep) return 0;

    const char *req_start = found_sep + sep_len;
    const size_t req_rem = msg_len - (size_t)(req_start - msg);
    const char *end = memchr(req_start, '\'', req_rem);
    if (!end || end == req_start) return 0;

    const size_t count = (size_t)(end - req_start);
    if (count >= capacity || count > 255) return -ENOSPC;
    for (size_t index = 0; index < count; ++index) {
        const unsigned char ch = (unsigned char)req_start[index];
        if (ch < 32 || ch > 126) return -EINVAL;
    }

    if (current && strlen(current) == count && !memcmp(current, req_start, count)) {
        return 0;
    }
    memcpy(required, req_start, count);
    required[count] = 0;
    return 1;
}

int msu_replace_component_vermagic(unsigned char **module, size_t *bytes,
    const char *current, const char *required)
{
    if (!module || !bytes || !required) return -EINVAL;
    struct msu_modinfo_location location;
    const int found = component_modinfo(*module, *bytes, &location);
    if (found <= 0) return found ? found : -EINVAL;
    if (current && strcmp((const char *)*module + location.section.sh_offset + location.magic_offset, current)) {
        return -ESTALE;
    }
    const size_t length = strlen(required);
    const size_t alignment = location.section.sh_addralign ? location.section.sh_addralign : 1;
    if (!length || length > 255 || alignment > 65536 || (alignment & (alignment - 1))) return -EINVAL;
    const size_t new_size = location.section.sh_size - location.magic_bytes + length;
    if (*bytes > 64U * 1024U * 1024U || new_size > 1024U * 1024U) return -EFBIG;
    const size_t offset = (*bytes + alignment - 1) & ~(alignment - 1);
    const size_t total = offset + new_size;
    unsigned char *updated = malloc(total);
    if (!updated) return -ENOMEM;
    memcpy(updated, *module, *bytes);
    memset(updated + *bytes, 0, offset - *bytes);
    const unsigned char *previous = *module + location.section.sh_offset;
    memcpy(updated + offset, previous, location.magic_offset);
    memcpy(updated + offset + location.magic_offset, required, length);
    memcpy(updated + offset + location.magic_offset + length,
           previous + location.magic_offset + location.magic_bytes,
           location.section.sh_size - location.magic_offset - location.magic_bytes);
    location.section.sh_offset = offset;
    location.section.sh_size = new_size;
    memcpy(updated + location.header_offset, &location.section, sizeof(location.section));
    free(*module);
    *module = updated;
    *bytes = total;
    return 0;
}
