#include "kernel_payload_loader.h"
#include "policy_layout_slots.h"
#include <algorithm>
#include <cstring>
#include <elf.h>
#include <stdexcept>

namespace maplesu::module_policy {
namespace {
[[noreturn]] void fail(const char* reason) {
    throw std::runtime_error(std::string("MODULE_POLICY_LOADER_") + reason);
}
constexpr const char* hooks[] = {"sel_write_context", "sel_write_access",
    "selinux_setprocattr", "sel_open_handle_status", "sel_read_handle_status",
    "sel_mmap_handle_status", "sk_filter_trim_cap", "commit_creds", "__skb_try_recv_datagram"};
constexpr const char* handlers[] = {"maplesu_policy_view_context", "maplesu_policy_view_access",
    "maplesu_policy_view_setprocattr", "maplesu_policy_view_status_open",
    "maplesu_policy_view_status_read", "maplesu_policy_view_status_mmap",
    "maplesu_policy_view_filter", "maplesu_policy_view_creds_changed", "maplesu_policy_view_receive"};
uint32_t instruction(const std::array<uint8_t, 16>& code, unsigned at) {
    uint32_t word = 0;
    for (unsigned i = 0; i < 4; ++i) word |= uint32_t(code[at + i]) << (8 * i);
    return word;
}
std::string hex_code(const std::array<uint8_t, 16>& code) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (auto byte : code) { out += digits[byte >> 4]; out += digits[byte & 15]; }
    return out;
}
bool compatible_hook_entry(const std::array<uint8_t, 16>& code, const std::array<uint8_t, 16>& expected,
                           bool dynamic_scs) {
    if (code == expected) return true;
    auto normalized = code;
    if (dynamic_scs) for (unsigned at = 0; at < code.size(); at += 4) {
        // Native dynamic SCS rewrites PACIASP to STR X30,[X18],#8.
        if (instruction(code, at) == 0xf800865e && instruction(expected, at) == 0xd503233f)
            std::copy_n(expected.begin() + at, 4, normalized.begin() + at);
    }
    if (normalized == expected) return true;
    // The SDK trampoline relocates the first live instruction, not the
    // reference image's complete prologue. All ARM64 HINT/BTI/PAC instructions,
    // dynamic SCS push, and MRS system-register reads (e.g. sp_el0) are PC-independent.
    const auto first = instruction(code, 0);
    if ((first & 0xfffff01fU) == 0xd503201fU || first == 0xf800865eU ||
        (first & 0xfff00000U) == 0xd5300000U) return true;
    // Ordinary integer/SIMD arithmetic and load/store instructions are independent
    // of the original PC. ADR/ADRP and literal loads need relocation support;
    // direct/register branch entries may already be a detour.
    const auto group = (first >> 25) & 15;
    return ((group == 8 || group == 9) && (first & 0x1f000000U) != 0x10000000U) ||
           ((group & 5) == 4 && (first & 0x3b000000U) != 0x18000000U) ||
           group == 5 || group == 13 || group == 7 || group == 15;
}
std::map<std::string, std::string> parse_config_values(std::string_view text) {
    std::map<std::string, std::string> values;
    if (text.empty() || text.size() > (8 << 20)) return values;
    while (!text.empty()) {
        auto end = text.find('\n');
        auto line = text.substr(0, end);
        text = end == text.npos ? std::string_view{} : text.substr(end + 1);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (!line.starts_with("CONFIG_")) continue;
        auto equals = line.find('=');
        if (equals == line.npos || equals == 7) continue;
        auto key = std::string(line.substr(0, equals));
        auto raw = line.substr(equals + 1);
        std::string value;
        if (raw.size() >= 2 && raw.front() == '"' && raw.back() == '"') {
            raw = raw.substr(1, raw.size() - 2);
            for (size_t i = 0; i < raw.size(); ++i) {
                if (raw[i] == '\\' && i + 1 < raw.size()) ++i;
                value.push_back(raw[i]);
            }
        } else {
            value = std::string(raw);
        }
        values[std::move(key)] = std::move(value);
    }
    return values;
}
}
bool bind_policy_payload_layout(PolicyPayload& payload, const std::vector<LayoutType>& reference,
                                const std::vector<uint8_t>& btf, const std::vector<KernelFunctionAbi>& functions) {
    const auto symbol = payload.exports.find("maplesu_policy_layout");
    if (symbol == payload.exports.end()) return false;
    using Table = maplesu_policy_layout_table;
    static_assert(sizeof(unsigned int) == 4 && sizeof(Table) == 24 + 4 * (2 * unsigned(MP_FIELD_COUNT) + unsigned(MP_TYPE_COUNT) + 2 * unsigned(MP_BIT_COUNT)));
    const auto at = symbol->second;
    if ((at & 3) || at > payload.image.size() || sizeof(Table) > payload.image.size() - at ||
        std::none_of(payload.segments.begin(), payload.segments.end(), [&](const auto& seg) {
            return (seg.flags & PF_W) && at >= seg.offset && at - seg.offset <= seg.size &&
                   sizeof(Table) <= seg.size - (at - seg.offset);
        })) fail("DYNAMIC_TABLE_RANGE");
    for (const auto& relocation : payload.relocations)
        if (uint64_t(relocation.offset) < uint64_t(at) + sizeof(Table) && uint64_t(relocation.offset) + 8 > at)
            fail("DYNAMIC_TABLE_RELOCATION");
    Table table;
    memcpy(&table, payload.image.data() + at, sizeof(table));
    if (table.magic != MAPLESU_POLICY_LAYOUT_MAGIC || table.version != MAPLESU_POLICY_LAYOUT_VERSION ||
        table.bytes != sizeof(table) || table.fields != MP_FIELD_COUNT || table.types != MP_TYPE_COUNT || table.ready)
        fail("DYNAMIC_TABLE_HEADER");
    struct Field { const char *type, *member; bool embedded; };
    const Field fields[] = {
#define MP_FIELD(type, member, embedded) {#type, #member, bool(embedded)},
        MAPLESU_POLICY_LAYOUT_FIELDS(MP_FIELD)
    MAPLESU_POLICY_OPTIONAL_LAYOUT_FIELDS(MP_FIELD)
#undef MP_FIELD
    };
    const Field bits[] = {
#define MP_BIT(type, member) {#type, #member, true},
        MAPLESU_POLICY_LAYOUT_BITS(MP_BIT)
#undef MP_BIT
    };
    const char* types[] = {
#define MP_TYPE(type) #type,
        MAPLESU_POLICY_LAYOUT_TYPES(MP_TYPE)
#undef MP_TYPE
    };
    auto type_name = [&](const char* type) -> std::string {
        if (std::string_view(type) != "maplesu_cred_security") return type;
        for (const auto& t : reference)
            if (t.name == "task_security_struct" || t.name == "cred_security_struct") return t.name;
        fail("DYNAMIC_CREDENTIAL_CONTRACT");
    };
    auto find_type = [&](const auto& layout, const std::string& name) -> const LayoutType& {
        auto t = std::find_if(layout.begin(), layout.end(), [&](const auto& item) { return item.name == name; });
        if (t == layout.end()) throw std::runtime_error("MODULE_POLICY_LOADER_DYNAMIC_CONTRACT:" + name);
        return *t;
    };
    auto find_field = [&](const auto& layout, const std::string& name, const std::string& member) -> const LayoutField& {
        const auto& t = find_type(layout, name);
        auto f = std::find_if(t.fields.begin(), t.fields.end(), [&](const auto& item) { return item.name == member; });
        if (f == t.fields.end()) throw std::runtime_error("MODULE_POLICY_LOADER_DYNAMIC_CONTRACT:" + name + "." + member);
        return *f;
    };
    std::vector<KernelFieldRelocation> relocations;
    std::vector<std::string> resized;
    // A new payload always has a complete compiler contract. Partial metadata
    // is not interpreted as permission to run unbound field accesses.
    for (unsigned i = 0; i < MP_FIELD_COUNT; ++i) {
        if (!table.alignments[i] && i == MP_FIELD_mm_struct_mm_lock_seq) continue;
        const auto name = type_name(fields[i].type);
        const auto& compiled = find_field(reference, name, fields[i].member);
        if ((compiled.bit_offset & 7) || (compiled.bit_size & 7) || !compiled.bit_size ||
            table.offsets[i] != compiled.bit_offset / 8) fail("DYNAMIC_COMPILED_OFFSET");
        const auto align = table.alignments[i];
        if (!align || align > 4096 || (align & (align - 1)) || table.offsets[i] % align)
            fail("DYNAMIC_COMPILED_ALIGNMENT");
        relocations.push_back({name, fields[i].member, fields[i].embedded, false, align * 8});
    }
    for (unsigned i = 0; i < MP_TYPE_COUNT; ++i) {
        const auto& compiled = find_type(reference, types[i]);
        if (!compiled.size || table.sizes[i] != compiled.size) fail("DYNAMIC_COMPILED_SIZE");
        resized.emplace_back(types[i]);
    }
    for (unsigned i = 0; i < MP_BIT_COUNT; ++i) {
        if (table.bit_offsets[i] || table.bit_widths[i] > 1) fail("DYNAMIC_COMPILED_BITS");
        if (!table.bit_widths[i]) continue;
        const auto& compiled = find_field(reference, bits[i].type, bits[i].member);
        if (!compiled.bit_size || compiled.bit_size > 32) fail("DYNAMIC_COMPILED_BIT_WIDTH");
        table.bit_offsets[i] = compiled.bit_offset;
        table.bit_widths[i] = compiled.bit_size;
        relocations.push_back({bits[i].type, bits[i].member, true, true});
    }
    // The caller permits reference offsets only for the exact kernel image.
    // Every cross-image installation requires the running kernel's BTF.
    if (!btf.empty()) {
        const auto actual = resolve_kernel_layout(btf, reference, relocations, resized, functions);
        if (find_field(actual, "selinux_policy", "policydb").bit_size !=
            uint64_t(find_type(actual, "policydb").size) * 8) fail("DYNAMIC_EMBEDDED_SIZE");
        for (unsigned i = 0; i < MP_FIELD_COUNT; ++i) {
            if (!table.alignments[i]) continue;
            if (!fields[i].embedded) continue;
            const auto name = type_name(fields[i].type);
            if (name == "selinux_policy" && std::string_view(fields[i].member) == "policydb") continue;
            uint64_t minimum = find_field(reference, name, fields[i].member).bit_size;
            const char* child = nullptr;
            if (name == "sock" && std::string_view(fields[i].member) == "__sk_common") child = "sock_common";
            if (name == "sk_buff" && std::string_view(fields[i].member) == "cb") child = "netlink_skb_parms";
            if (child) {
                minimum = 0;
                for (const auto& field : find_type(actual, child).fields)
                    minimum = std::max(minimum, uint64_t(field.bit_offset) + field.bit_size);
            }
            if (find_field(actual, name, fields[i].member).bit_size < minimum)
                throw std::runtime_error("MODULE_POLICY_LOADER_DYNAMIC_EMBEDDED_BOUNDS:" + name + "." + fields[i].member);
        }
        for (unsigned i = 0; i < MP_FIELD_COUNT; ++i) if (table.alignments[i])
            table.offsets[i] = find_field(actual, type_name(fields[i].type), fields[i].member).bit_offset / 8;
        for (unsigned i = 0; i < MP_TYPE_COUNT; ++i) table.sizes[i] = find_type(actual, types[i]).size;
        for (unsigned i = 0; i < MP_BIT_COUNT; ++i) if (table.bit_widths[i]) {
            const auto& field = find_field(actual, bits[i].type, bits[i].member);
            table.bit_offsets[i] = field.bit_offset;
            table.bit_widths[i] = field.bit_size;
        }
    }
    table.ready = 1;
    memcpy(payload.image.data() + at, &table, sizeof(table));
    return true;
}
static unsigned load_policy_view(const KernelPolicyBundle& bundle, std::string_view build_id,
                                uint32_t page_size, const std::vector<uint8_t>& btf, PolicyKernelIo& io,
                                bool preflight_only, std::string_view release, std::string_view config, bool allow_unverified) {
    auto selected_bundle = bundle;
    (void)allow_unverified;
    (void)release;
    if (page_size != bundle.page_size)
        fail("IMAGE_UNVERIFIED");
    const bool cross_image = build_id.empty() || build_id != bundle.build_id;
    if (cross_image) {
        if (btf.empty()) fail("IMAGE_UNVERIFIED");
        if (!bundle.layout) fail("LAYOUT_MISSING");
    }
    const auto functions = cross_image && bundle.compatibility ? bundle.compatibility->functions :
        std::vector<KernelFunctionAbi>{};
    auto fallback_symbols = [](std::string_view sym) -> std::vector<std::string> {
        if (sym == "__kmalloc_cache_noprof") return {"kmalloc_trace", "kmem_cache_alloc_trace"};
        if (sym == "kmalloc_trace") return {"__kmalloc_cache_noprof", "kmem_cache_alloc_trace"};
        if (sym == "kmem_cache_alloc_trace") return {"kmalloc_trace", "__kmalloc_cache_noprof"};
        if (sym == "find_vma") return {"__find_vma"};
        if (sym == "__find_vma") return {"find_vma"};
        if (sym == "printk") return {"_printk"};
        if (sym == "_printk") return {"printk"};
        if (sym == "__fortify_panic") return {"fortify_panic"};
        if (sym == "fortify_panic") return {"__fortify_panic"};
        if (sym == "__list_add_valid_or_report") return {"__list_add_valid"};
        if (sym == "__list_add_valid") return {"__list_add_valid_or_report"};
        if (sym == "__list_del_entry_valid_or_report") return {"__list_del_entry_valid"};
        if (sym == "__list_del_entry_valid") return {"__list_del_entry_valid_or_report"};
        if (sym == "ebitmap_equal") return {"ebitmap_cmp"};
        if (sym == "ebitmap_cmp") return {"ebitmap_equal"};
        if (sym == "__alloc_pages_nodemask") return {"__alloc_pages", "__alloc_pages_noprof"};
        if (sym == "__alloc_pages") return {"__alloc_pages_noprof", "__alloc_pages_nodemask"};
        if (sym == "__alloc_pages_noprof") return {"__alloc_pages", "__alloc_pages_nodemask"};
        if (sym == "caches_clean_inval_pou") return {"__flush_icache_range"};
        if (sym == "__flush_icache_range") return {"caches_clean_inval_pou"};
        if (sym == "__pi_scs_patch") return {"scs_patch"};
        if (sym == "scs_patch") return {"__pi_scs_patch"};
        constexpr std::string_view suffix = "_noprof";
        if (sym.size() > suffix.size() && sym.ends_with(suffix))
            return {std::string(sym.substr(0, sym.size() - suffix.size()))};
        if (sym == "vmalloc" || sym == "__kmalloc")
            return {std::string(sym) + "_noprof"};
        return {};
    };
    auto is_optional_disabled_static_key = [](std::string_view sym) -> bool {
        return sym == "kasan_flag_enabled" || sym == "mem_alloc_profiling_key";
    };
    std::map<std::string, uint64_t> resolved;
    std::vector<std::string> optional_zero_keys;
    auto lookup = [&](const char* n) -> uint64_t {
        auto it = resolved.find(n);
        if (it != resolved.end()) return it->second;
        uint64_t address = 0;
        bool found = false;
        try {
            address = io.native_symbol(n);
            found = true;
        } catch (...) {
            for (const auto& alt : fallback_symbols(n)) {
                try {
                    address = io.native_symbol(alt.c_str());
                    found = true;
                    break;
                } catch (...) {}
            }
            if (!found && is_optional_disabled_static_key(n)) {
                if (std::find(optional_zero_keys.begin(), optional_zero_keys.end(), n) == optional_zero_keys.end())
                    optional_zero_keys.emplace_back(n);
                return 0;
            }
            if (!found) throw;
        }
        if (address < 0xffff000000000000ULL) fail("SYMBOL_ADDRESS");
        resolved.emplace(n, address);
        return address;
    };
    std::map<std::string, uint64_t> callable_symbols;
    auto callable = [&](const char* n) {
        auto it = callable_symbols.find(n);
        if (it != callable_symbols.end()) return it->second;
        uint64_t address = 0;
        bool found = false;
        try {
            address = io.lookup(n);
            found = true;
        } catch (...) {
            for (const auto& alt : fallback_symbols(n)) {
                try {
                    address = io.lookup(alt.c_str());
                    found = true;
                    break;
                } catch (...) {}
            }
            if (!found) throw;
        }
        if (address < 0xffff000000000000ULL) fail("SYMBOL_ADDRESS");
        callable_symbols.emplace(n, address);
        return address;
    };

    struct CandidateImage {
        std::span<const uint8_t> image;
        std::span<const std::pair<std::string_view, std::string_view>> overrides{};
        size_t variant_mismatches = 0;
        size_t total_mismatches = 0;
        size_t index = 0;
    };
    std::vector<CandidateImage> candidates{{bundle.image, {}, 0, 0, 0}};
    if (cross_image && bundle.compatibility) {
        const auto& contract = *bundle.compatibility;
        for (size_t i = 0; i < contract.payload_variants.size(); ++i)
            candidates.push_back({contract.payload_variants[i].image, contract.payload_variants[i].config, 0, 0, i + 1});
        const auto config_values = parse_config_values(config);
        std::vector<std::string_view> variant_keys;
        for (const auto& variant : contract.payload_variants)
            for (const auto& [key, _] : variant.config)
                if (std::find(variant_keys.begin(), variant_keys.end(), key) == variant_keys.end())
                    variant_keys.push_back(key);
        auto expected_for = [&](const CandidateImage& candidate, std::string_view key) -> std::string_view {
            if (!candidate.overrides.empty()) {
                auto it = std::find_if(candidate.overrides.begin(), candidate.overrides.end(),
                    [&](const auto& pair) { return pair.first == key; });
                if (it != candidate.overrides.end()) return it->second;
            }
            auto base_it = std::find_if(contract.config.begin(), contract.config.end(),
                [&](const auto& pair) { return pair.first == key; });
            return base_it != contract.config.end() ? base_it->second : std::string_view{};
        };
        if (!config_values.empty()) {
            for (auto& candidate : candidates) {
                for (const auto& key : variant_keys) {
                    const auto expected = expected_for(candidate, key);
                    if (expected.empty()) continue;
                    auto found = config_values.find(std::string(key));
                    const std::string_view actual = found == config_values.end() ? std::string_view("n") : std::string_view(found->second);
                    if (actual != expected) ++candidate.variant_mismatches;
                }
                for (const auto& [key, base_expected] : contract.config) {
                    const auto expected = !candidate.overrides.empty() ? expected_for(candidate, key) : base_expected;
                    auto found = config_values.find(std::string(key));
                    const std::string_view actual = found == config_values.end() ? std::string_view("n") : std::string_view(found->second);
                    if (actual != expected) ++candidate.total_mismatches;
                }
            }
            std::stable_sort(candidates.begin(), candidates.end(), [](const CandidateImage& a, const CandidateImage& b) {
                if (a.variant_mismatches != b.variant_mismatches) return a.variant_mismatches < b.variant_mismatches;
                if (a.total_mismatches != b.total_mismatches) return a.total_mismatches < b.total_mismatches;
                return a.index < b.index;
            });
        } else if (candidates.size() > 1) {
            // When /proc/config.gz is absent on OEM builds, prefer Clang LTO + default page-block order first.
            std::stable_sort(candidates.begin(), candidates.end(), [&](const CandidateImage& a, const CandidateImage& b) {
                const bool a_lto = expected_for(a, "CONFIG_LTO_CLANG") == "y";
                const bool b_lto = expected_for(b, "CONFIG_LTO_CLANG") == "y";
                if (a_lto != b_lto) return a_lto > b_lto;
                return a.index < b.index;
            });
        }
    }

    PolicyPayload payload;
    bool payload_ready = false;
    std::string last_candidate_error;
    for (const auto& candidate : candidates) {
        try {
            auto parsed = parse_policy_payload(candidate.image, page_size);
            if (parsed.exports.contains("maplesu_policy_layout")) {
                if (!bundle.layout) fail("LAYOUT_MISSING");
                bind_policy_payload_layout(parsed, bundle.layout(), btf, functions);
            } else if (!btf.empty()) {
                if (!bundle.layout) fail("LAYOUT_MISSING");
                verify_kernel_layout(btf, bundle.layout(), functions);
            }
            for (const auto& r : parsed.relocations)
                if (!r.symbol.empty()) lookup(r.symbol.c_str());
            payload = std::move(parsed);
            selected_bundle.image = candidate.image;
            if (candidate.index != 0) io.progress("config-payload-selected");
            if (payload.exports.contains("maplesu_policy_layout"))
                io.progress(btf.empty() ? "dynamic-layout-reference-attempt:btf-missing" : "dynamic-layout-bound:btf");
            payload_ready = true;
            break;
        } catch (const std::exception& error) {
            if (last_candidate_error.empty()) last_candidate_error = error.what();
        }
    }
    if (!payload_ready)
        throw std::runtime_error(last_candidate_error.empty() ? "MODULE_POLICY_LOADER_IMAGE_UNVERIFIED" : last_candidate_error);

    // Transport metadata must describe the same image that passed selection.
    io.select_bundle(selected_bundle);
    const auto scs_sites = bundle.dynamic_scs ? policy_scs_patch_sites(payload) : std::vector<uint32_t>{};
    const char* protection[] = {"set_memory_nx", "set_memory_rw", "set_memory_ro", "set_memory_x"};
    for (const auto* n : protection) callable(n);
    if (!bundle.cache_function || (std::string_view(bundle.cache_function) != "caches_clean_inval_pou" &&
                                  std::string_view(bundle.cache_function) != "__flush_icache_range"))
        fail("CACHE_FUNCTION");
    callable(bundle.cache_function);
    bool alternatives_returns_status = bundle.alternatives_returns_status;
    if (payload.alternative_bytes) {
        callable("apply_alternatives_module");
        if (!btf.empty()) {
            try {
                auto desc = describe_kernel_layout(btf, {}, {"apply_alternatives_module"});
                if (!desc.functions.empty() && !desc.functions[0].signature.empty())
                    alternatives_returns_status = !desc.functions[0].signature.starts_with("fv(");
            } catch (...) {}
        }
    }
    bool patch_scs = false;
    uint8_t scs_arguments = bundle.scs_arguments;
    if (bundle.dynamic_scs) {
        if (bundle.scs_arguments != 2 && bundle.scs_arguments != 3) fail("SCS_ARGUMENTS");
        if (!bundle.scs_function || (std::string_view(bundle.scs_function) != "__pi_scs_patch" &&
                                    std::string_view(bundle.scs_function) != "scs_patch")) fail("SCS_FUNCTION");
        callable(bundle.scs_function);
        if (!btf.empty()) {
            for (const char* scs_candidate : {bundle.scs_function,
                    std::string_view(bundle.scs_function) == "__pi_scs_patch" ? "scs_patch" : "__pi_scs_patch"}) {
                try {
                    auto desc = describe_kernel_layout(btf, {}, {scs_candidate});
                    if (!desc.functions.empty()) {
                        const auto& sig = desc.functions[0].signature;
                        auto open = sig.find('(');
                        if (open != std::string::npos) {
                            int paren_depth = 0;
                            int brace_depth = 0;
                            size_t top_params = 0;
                            for (size_t idx = open; idx < sig.size(); ++idx) {
                                char ch = sig[idx];
                                if (ch == '(') ++paren_depth;
                                else if (ch == ')') {
                                    --paren_depth;
                                    if (paren_depth == 0) break;
                                } else if (ch == '{') ++brace_depth;
                                else if (ch == '}') --brace_depth;
                                else if (ch == ';' && paren_depth == 1 && brace_depth == 0) ++top_params;
                            }
                            if (top_params == 2 || top_params == 3)
                                scs_arguments = static_cast<uint8_t>(top_params);
                        }
                        break;
                    }
                } catch (...) {}
            }
        }
        callable("static_key_count");
        lookup("dynamic_scs_enabled");
    }
    std::array<uint64_t, std::size(hooks)> targets{};
    std::array<std::array<uint8_t, 16>, std::size(hooks)> entries{};
    for (unsigned i = 0; i < targets.size(); ++i) {
        targets[i] = lookup(hooks[i]);
        if ((targets[i] & 3) || std::find(targets.begin(), targets.begin() + i, targets[i]) != targets.begin() + i)
            fail("HOOK_ALIAS");
        io.read(targets[i], entries[i]);
        if (!compatible_hook_entry(entries[i], bundle.hook_code[i], bundle.dynamic_scs))
            throw std::runtime_error(std::string("MODULE_POLICY_LOADER_HOOK_CONFLICT:") + hooks[i] +
                ":expected=" + hex_code(bundle.hook_code[i]) + ":observed=" + hex_code(entries[i]));
    }
    if (preflight_only) return 0;
    // Capability reporting with hiding disabled must not allocate executable
    // SDK requests or run kernel code. Read live execution state only when the
    // requested Hide installation is actually being prepared.
    if (bundle.dynamic_scs) {
        const std::array<uint64_t, 1> key_arg{resolved.at("dynamic_scs_enabled")};
        io.progress("static_key_count");
        auto count = static_cast<int32_t>(io.call(callable("static_key_count"), key_arg));
        if (count < 0) fail("SCS_KEY");
        patch_scs = count > 0;
    }
    // All layout, image, imports and target-byte checks precede allocation.
    uint64_t allocation = 0;
    bool owned = false;
    bool retained = false;
    uint64_t activation = 0;
    bool activation_attempted = false;
    try {
        const auto total = uint32_t(payload.image.size() + 65536);
        io.progress("allocate-payload");
        allocation = io.allocate(total);
        if (allocation < 0xffff000000000000ULL || (allocation & (page_size - 1)) ||
            allocation > UINT64_MAX - total) fail("ALLOCATION");
        owned = true;
        const auto base = (allocation + 65535) & ~uint64_t(65535);
        activation = base + payload.image.size();
        if (activation + page_size > allocation + total) fail("ACTIVATION_ALLOCATION");
        for (const auto& optional_key : optional_zero_keys)
            resolved[optional_key] = activation + 64;
        relocate_policy_payload(payload, base, resolved);
        std::array<std::vector<uint8_t>, std::size(hooks)> dispatches;
        for (unsigned i = 0; i < dispatches.size(); ++i) {
            dispatches[i] = io.dispatch(i, base + payload.exports.at("maplesu_policy_view_handles"),
                                       base + payload.exports.at(handlers[i]), activation);
            if (dispatches[i].empty() || (dispatches[i].size() & 3)) fail("DISPATCH");
        }
        // Once a protection call is attempted, its execution/cleanup may have
        // succeeded despite a transport error. Retain the image for this boot.
        // Store's persisted attempt prevents a second allocation/install.
        retained = true;
        auto call = [&](const char* n, uint64_t a, uint64_t b, bool check) {
            const std::array<uint64_t, 2> args{a, b};
            io.progress(n);
            auto value = io.call(callable(n), args);
            if (check && static_cast<int32_t>(value)) fail("KERNEL_CALL");
        };
        call("set_memory_nx", base, payload.image.size() / page_size + 1, true);
        call("set_memory_rw", base, payload.image.size() / page_size + 1, true);
        // The separate RW/NX gate is zero before the first hook is exposed.
        // A partial installation remains an ordinary pass-through for this boot.
        const std::array<uint8_t, 4> disabled{};
        io.write(activation, disabled);
        std::array<uint8_t, 4> gate{};
        io.read(activation, gate);
        if (gate != disabled) fail("ACTIVATION_READBACK");
        if (!optional_zero_keys.empty()) {
            const std::array<uint8_t, 32> zero_static_key{};
            io.write(activation + 64, zero_static_key);
            std::array<uint8_t, 32> observed_static_key{};
            io.read(activation + 64, observed_static_key);
            if (observed_static_key != zero_static_key) fail("ACTIVATION_READBACK");
        }
        io.progress("write-payload");
        io.write(base, payload.image);
        std::vector<uint8_t> observed(payload.image.size());
        io.read(base, observed);
        if (observed != payload.image) fail("READBACK");
        if (payload.alternative_bytes)
            call("apply_alternatives_module", base + payload.alternatives, payload.alternative_bytes,
                 alternatives_returns_status);
        if (patch_scs) {
            // Follow native module_finalize: alternatives, dynamic SCS, cache
            // publication, then executable permissions. No callback runs yet.
            if (payload.alternative_bytes) io.read(base, observed);
            auto expected = observed;
            for (auto site : scs_sites) {
                const auto before = uint32_t(expected[site]) | uint32_t(expected[site + 1]) << 8 |
                    uint32_t(expected[site + 2]) << 16 | uint32_t(expected[site + 3]) << 24;
                if (before != 0xd503233f && before != 0xd50323bf) fail("SCS_ALTERNATIVE_CONFLICT");
                const auto after = before == 0xd503233f ? 0xf800865eU : 0xf85f8e5eU;
                for (unsigned i = 0; i < 4; ++i)
                    expected[site + i] = (after >> (i * 8)) & 255;
            }
            const std::array<uint64_t, 3> args{base + payload.scs_frames, payload.scs_frame_bytes, 1};
            io.progress(bundle.scs_function);
            if (static_cast<int32_t>(io.call(callable(bundle.scs_function),
                    std::span(args).first(scs_arguments)))) fail("KERNEL_CALL");
            // One readback for the image, not one SDK round-trip per site.
            io.read(base, observed);
            if (observed != expected) fail("SCS_READBACK");
        }
        // Native cache maintenance uses the running CPU feature selection.
        // Never execute this image while its bytes or page permissions change.
        call(bundle.cache_function, base, base + payload.image.size(), false);
        for (const auto& seg : payload.segments) {
            if (seg.flags & PF_W) continue;
            auto first = seg.offset & ~(uint64_t(page_size) - 1);
            auto pages = ((seg.offset + seg.size + page_size - 1) / page_size) - first / page_size;
            call("set_memory_ro", base + first, pages, true);
            if (seg.flags & PF_X) call("set_memory_x", base + first, pages, true);
        }
        // The prepared policy, independent SID table and status page must exist
        // before any application can reach a dispatcher.
        io.progress("prepare-snapshot");
        if (static_cast<int32_t>(io.call(base + payload.exports.at("maplesu_policy_view_prepare"), {})))
            fail("PREPARE");
        for (unsigned i = 0; i < targets.size(); ++i) {
            io.progress(hooks[i]);
            std::array<uint8_t, 16> current{};
            io.read(targets[i], current);
            if (current != entries[i])
                throw std::runtime_error(std::string("MODULE_POLICY_LOADER_HOOK_CHANGED:") + hooks[i] +
                    ":observed=" + hex_code(current));
            io.hook(targets[i], dispatches[i]);
        }
        io.progress("activate-hidden-view");
        activation_attempted = true;
        io.activate(activation, true);
        return 3;
    } catch (...) {
        try { io.abort(); }
        catch (...) { io.progress("transport-abort-failed"); }
        if (activation_attempted) {
            try { io.activate(activation, false); }
            catch (...) { io.progress("activation-cancel-failed"); }
        }
        // Only an unpublished allocation with no attempted kernel call can be
        // released here. No hot-unload of executable code or policy objects.
        if (owned && !retained) {
            try { io.release(allocation); } catch (...) {}
        }
        throw;
    }
}
unsigned install_policy_view(const KernelPolicyBundle& bundle, std::string_view build_id,
                             uint32_t page_size, const std::vector<uint8_t>& btf, PolicyKernelIo& io,
                             std::string_view release, std::string_view config, bool allow_unverified) {
    return load_policy_view(bundle, build_id, page_size, btf, io, false, release, config, allow_unverified);
}
void preflight_policy_view(const KernelPolicyBundle& bundle, std::string_view build_id,
                           uint32_t page_size, const std::vector<uint8_t>& btf, PolicyKernelIo& io,
                           std::string_view release, std::string_view config, bool allow_unverified) {
    (void)load_policy_view(bundle, build_id, page_size, btf, io, true, release, config, allow_unverified);
}
}
