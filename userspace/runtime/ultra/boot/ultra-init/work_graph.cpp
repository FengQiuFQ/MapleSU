// SPDX-License-Identifier: GPL-3.0-only
#include "work_graph.h"
#include "../../policy/kernel_layout.h"
#include <cstring>
#include <stdexcept>

namespace maplesu::early_init {
namespace {
class Graph {
    const std::vector<uint8_t>& data;
    std::vector<size_t> types{0};
    size_t strings, string_bytes;
    uint32_t word(size_t at) const {
        if (at > data.size() || data.size() - at < 4) throw std::runtime_error("bridge graph word");
        return uint32_t(data[at]) | uint32_t(data[at + 1]) << 8 | uint32_t(data[at + 2]) << 16 | uint32_t(data[at + 3]) << 24;
    }
    std::string name(uint32_t at) const {
        if (at >= string_bytes) throw std::runtime_error("bridge graph name");
        const char *begin = reinterpret_cast<const char *>(data.data() + strings + at);
        const char *end = static_cast<const char *>(memchr(begin, 0, string_bytes - at));
        if (!end) throw std::runtime_error("bridge graph name");
        return {begin, end};
    }
    std::string signature(uint32_t id, unsigned int depth = 0, bool pointer = false) const {
        if (!id) return "v";
        if (depth >= 32) throw std::runtime_error("bridge graph depth");
        size_t at = 0;
        uint32_t kind = 0;
        for (unsigned int n = 0; n < 64; ++n) {
            if (!id) return "v";
            if (id >= types.size()) throw std::runtime_error("bridge graph type");
            at = types[id]; kind = word(at + 4) >> 24 & 31;
            if (kind != 8 && kind != 9 && kind != 10 && kind != 11 && kind != 18) break;
            id = word(at + 8);
            if (n == 63) throw std::runtime_error("bridge graph modifiers");
        }
        const auto count = word(at + 4) & 65535, value = word(at + 8);
        const auto nested = [&](uint32_t next, bool indirect = false) { return signature(next, depth + 1, indirect); };
        const auto bounded = [](const std::string& result) {
            if (result.size() > 65536) throw std::runtime_error("bridge graph length");
        };
        switch (kind) {
        case 1: return "i" + std::to_string(value) + ":" + std::to_string(word(at + 12));
        case 2: return "*" + nested(value, true);
        case 3: return "a" + std::to_string(word(at + 20)) + ":" + nested(word(at + 12));
        case 4: case 5: {
            std::string result = std::string(kind == 4 ? "s" : "u") + name(word(at));
            if (pointer && word(at)) return result;
            result += ":" + std::to_string(value) + "{";
            for (uint32_t n = 0; n < count; ++n) {
                const size_t field = at + 12 + n * 12;
                const auto label = name(word(field));
                result += std::to_string(label.size()) + ":" + label + "@" + std::to_string(word(field + 8)) +
                    "=" + nested(word(field + 4)) + ";";
                bounded(result);
            }
            return result + "}";
        }
        case 6: case 19: {
            std::string result = "e" + std::to_string(value) + (word(at + 4) >> 31 ? "s{" : "u{");
            for (uint32_t n = 0; n < count; ++n) {
                const size_t field = at + 12 + n * (kind == 6 ? 8 : 12);
                uint64_t number = word(field + 4);
                if (kind == 19) number |= uint64_t(word(field + 8)) << 32;
                result += name(word(field)) + "=" + std::to_string(number) + ";";
                bounded(result);
            }
            return result + "}";
        }
        case 7: return std::string(word(at + 4) >> 31 ? "u" : "s") + name(word(at));
        case 12: return nested(value);
        case 13: {
            std::string result = "f" + nested(value) + "(";
            for (uint32_t n = 0; n < count; ++n) {
                result += nested(word(at + 16 + n * 8)) + ";"; bounded(result);
            }
            return result + ")";
        }
        default: throw std::runtime_error("bridge graph kind");
        }
    }
public:
    explicit Graph(const std::vector<uint8_t>& bytes) : data(bytes) {
        // Reuse the production reader's complete header/record bounds checks.
        maplesu::module_policy::describe_kernel_layout(data, {{"work_struct", {}}});
        strings = size_t(word(4)) + word(16); string_bytes = word(20);
        const size_t begin = size_t(word(4)) + word(8), end = begin + word(12);
        for (size_t at = begin; at < end;) {
            const auto kind = word(at + 4) >> 24 & 31, count = word(at + 4) & 65535;
            size_t extra = 0;
            switch (kind) {
            case 1: case 14: case 17: extra = 4; break;
            case 3: extra = 12; break;
            case 4: case 5: case 15: case 19: extra = count * 12; break;
            case 6: case 13: extra = count * 8; break;
            default: break;
            }
            types.push_back(at); at += 12 + extra;
        }
    }
    std::vector<WorkTypeGraph> describe(const std::vector<std::string>& required) const {
        std::vector<WorkTypeGraph> result;
        for (const auto& label : required) {
            std::string selected;
            for (size_t id = 1; id < types.size(); ++id) {
                const auto at = types[id];
                if ((word(at + 4) >> 24 & 31) != 4 || name(word(at)) != label) continue;
                auto actual = signature(static_cast<uint32_t>(id));
                if (!selected.empty() && selected != actual) throw std::runtime_error("AMBIGUOUS:" + label);
                selected = std::move(actual);
            }
            if (selected.empty()) throw std::runtime_error("MISSING:" + label);
            result.push_back({label, std::move(selected)});
        }
        return result;
    }
};
}
std::vector<WorkTypeGraph> work_type_graphs(const std::vector<uint8_t>& btf,
    const std::vector<std::string>& required) { return Graph(btf).describe(required); }
}
