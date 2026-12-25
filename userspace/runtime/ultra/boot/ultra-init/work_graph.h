// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace maplesu::early_init {
struct WorkTypeGraph { std::string name, signature; };
std::vector<WorkTypeGraph> work_type_graphs(const std::vector<uint8_t>& btf,
    const std::vector<std::string>& required);
}
