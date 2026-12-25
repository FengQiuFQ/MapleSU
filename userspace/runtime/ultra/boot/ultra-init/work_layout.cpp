// SPDX-License-Identifier: GPL-3.0-only
#include "work_layout.h"
#include "work_graph.h"
#include "../../policy/kernel_layout.h"
#include <cerrno>
#include <cstring>
#include <new>
#include <stdexcept>

namespace {
constexpr size_t limit = 64U * 1024U * 1024U;
const char *const selectors[] = {"work_struct", "delayed_work", "user_namespace", "srcu_struct"};
struct Variant { const unsigned char *contract, *module; size_t contract_bytes, module_bytes; };
bool range(size_t offset, size_t count, size_t bytes) {
    return offset <= bytes && count <= bytes - offset;
}
uint32_t word(const unsigned char *at) {
    return uint32_t(at[0]) | uint32_t(at[1]) << 8 | uint32_t(at[2]) << 16 | uint32_t(at[3]) << 24;
}
uint64_t wide(const unsigned char *at) { return word(at) | uint64_t(word(at + 4)) << 32; }
bool module_header(const unsigned char *data, size_t bytes) {
    return bytes >= 64 && !memcmp(data, "\177ELF\2\1\1", 7) &&
        word(data + 16) == (183U << 16 | 1U) && (word(data + 52) & 65535) == 64;
}
int find_variant(const unsigned char *data, size_t bytes, Variant& result) {
    if (!data || bytes > limit || !module_header(data, bytes)) return -ENOEXEC;
    const uint64_t sections = wide(data + 40);
    const unsigned int stride = word(data + 56) >> 16;
    const unsigned int count = word(data + 60) & 65535, names_index = word(data + 60) >> 16;
    if (stride != 64 || !count || names_index >= count || !range(sections, size_t(count) * 64, bytes)) return -ENOEXEC;
    struct Section { uint32_t name, type; uint64_t flags, offset, bytes; };
    const auto section = [&](unsigned int index) {
        const auto *at = data + sections + index * 64;
        return Section{word(at), word(at + 4), wide(at + 8), wide(at + 24), wide(at + 32)};
    };
    const auto names = section(names_index);
    if (names.type != 3 || !range(names.offset, names.bytes, bytes)) return -ENOEXEC;
    int found = 0;
    for (unsigned int index = 1; index < count; ++index) {
        const auto row = section(index);
        if (row.name >= names.bytes) return -ENOEXEC;
        const char *name = reinterpret_cast<const char *>(data + names.offset + row.name);
        if (!memchr(name, 0, names.bytes - row.name)) return -ENOEXEC;
        if (strcmp(name, ".msu.bridge.work56")) continue;
        if (found++ || row.type != 1 || row.flags || row.bytes < 32 ||
            !range(row.offset, row.bytes, bytes)) return -EPROTO;
        const auto *at = data + row.offset;
        const size_t contract_bytes = word(at + 12);
        const uint64_t module_bytes = wide(at + 16);
        if (memcmp(at, "MSUBWV01", 8) || word(at + 8) != 32 || wide(at + 24) ||
            contract_bytes > 256U * 1024U || module_bytes > limit ||
            !range(32, contract_bytes, row.bytes) ||
            module_bytes != row.bytes - 32 - contract_bytes ||
            !module_header(at + 32 + contract_bytes, static_cast<size_t>(module_bytes))) return -EPROTO;
        result = {at + 32, at + 32 + contract_bytes, contract_bytes, static_cast<size_t>(module_bytes)};
    }
    return found;
}
std::vector<maplesu::early_init::WorkTypeGraph> contract(const Variant& variant) {
    if (variant.contract_bytes < 12 || memcmp(variant.contract, "MSUWGR01", 8) ||
        word(variant.contract + 8) != 4) throw std::runtime_error("bridge graph header");
    size_t at = 12;
    std::vector<maplesu::early_init::WorkTypeGraph> result;
    for (const auto *selector : selectors) {
        if (!range(at, 8, variant.contract_bytes)) throw std::runtime_error("bridge graph record");
        const size_t name_bytes = word(variant.contract + at), graph_bytes = word(variant.contract + at + 4);
        at += 8;
        if (name_bytes != strlen(selector) || !graph_bytes || graph_bytes > 65536 ||
            !range(at, name_bytes + graph_bytes, variant.contract_bytes) ||
            memcmp(variant.contract + at, selector, name_bytes) ||
            memchr(variant.contract + at, 0, name_bytes + graph_bytes)) throw std::runtime_error("bridge graph shape");
        at += name_bytes;
        result.push_back({selector, std::string(reinterpret_cast<const char *>(variant.contract + at), graph_bytes)});
        at += graph_bytes;
    }
    if (at != variant.contract_bytes) throw std::runtime_error("bridge graph tail");
    return result;
}
}

extern "C" int msu_bridge_variant_present(const unsigned char *module, size_t bytes) {
    Variant variant{};
    const int result = find_variant(module, bytes, variant);
    // Ordinary malformed ELF retains the existing loader/binder's own error.
    return result == -ENOEXEC ? 0 : result;
}

extern "C" int msu_bridge_variant_select(unsigned char *module, size_t *bytes,
    const unsigned char *btf, size_t btf_bytes) {
    if (!bytes) return -EINVAL;
    Variant variant{};
    const int present = find_variant(module, *bytes, variant);
    if (present <= 0) return present;
    try {
        const auto expected = contract(variant);
        // Kernels without BTF retain their existing compiled-component path.
        if (!btf && !btf_bytes) return 0;
        if (!btf || btf_bytes > limit) return -EINVAL;
        const std::vector<uint8_t> target(btf, btf + btf_bytes);
        using namespace maplesu::module_policy;
        const auto layout = describe_kernel_layout(target, {{"work_struct", {}}});
        if (layout.types[0].size == 48) return 0;
        if (layout.types[0].size != 56) return -EPROTO;
        const auto actual = maplesu::early_init::work_type_graphs(target,
            {selectors[0], selectors[1], selectors[2], selectors[3]});
        for (size_t index = 0; index < actual.size(); ++index)
            if (actual[index].name != expected[index].name || actual[index].signature != expected[index].signature)
                return -EPROTO;
        memmove(module, variant.module, variant.module_bytes);
        *bytes = variant.module_bytes;
        return 1;
    } catch (const std::bad_alloc&) { return -ENOMEM; }
      catch (const std::exception&) { return -EPROTO; }
}
