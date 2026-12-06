#include "kernel_payload_io_fixture.h"
#include <fstream>
#include <iterator>
#include <cstdio>

namespace {
unsigned cases;
std::vector<uint8_t> read(const char* path) {
    std::ifstream input(path, std::ios::binary); assert(input);
    return {(std::istreambuf_iterator<char>(input)), {}};
}
std::string config_text(const KernelPolicyCompatibility& contract,
                        const std::vector<std::pair<std::string, std::string>>& overrides) {
    std::map<std::string, std::string> values(contract.config.begin(), contract.config.end());
    for (const auto& [key, value] : overrides) values[key] = value;
    std::string result;
    for (const auto& [key, value] : values) result += key + "=" + value + "\n";
    return result;
}
void native_entries(Io& io, const KernelPolicyBundle& bundle) {
    for (const auto& entry : bundle.compatibility->native_code)
        io.native_bytes[io.lookup(entry.name.c_str())] = entry.entries.front();
    for (unsigned i = 0; i < std::size(hook_names); ++i)
        io.native_bytes[io.lookup(hook_names[i])] = bundle.hook_code[i];
    io.events.clear();
}
template<class F> void rejected(F action, Io& io) {
    bool failed = false;
    try { action(); } catch (const std::runtime_error&) { failed = true; }
    assert(failed && !io.allocations && !io.hooks && !io.activation_enabled);
    ++cases;
}
}

int main(int argc, char** argv) {
    assert(argc == 2);
    const auto btf = read(argv[1]);
    unsigned tested = 0;
    for (auto bundle : kernel_policy_bundles()) {
        if (!bundle.compatibility || bundle.compatibility->payload_variants.empty()) continue;
        ++tested;
        auto contract = *bundle.compatibility;
        bundle.compatibility = &contract;
        const auto release = contract.kernel_series + ".0-test";
        auto exercise = [&](const auto& overrides, std::span<const uint8_t> expected_image) {
            const auto config = config_text(contract, overrides);
            Io probe; native_entries(probe, bundle);
            preflight_policy_view(bundle, "different-image", bundle.page_size, btf, probe, release, config);
            assert(std::equal(probe.selected_image.begin(), probe.selected_image.end(),
                              expected_image.begin(), expected_image.end()));
            assert(!probe.allocations && !probe.hooks && probe.memory.empty()); ++cases;
            Io state; native_entries(state, bundle);
            state.inspect_prepare = [&](const Io& observed) {
                auto expected = parse_policy_payload(expected_image, bundle.page_size);
                bind_policy_payload_layout(expected, bundle.layout(), btf, contract.functions);
                relocate_policy_payload(expected, observed.allocation, observed.symbols);
                assert(std::equal(expected.image.begin(), expected.image.end(), observed.memory.begin()));
                assert(!observed.hooks && !observed.activation_enabled); ++cases;
            };
            assert(install_policy_view(bundle, "different-image", bundle.page_size, btf, state, release, config) == 3);
            assert(std::equal(state.selected_image.begin(), state.selected_image.end(),
                              expected_image.begin(), expected_image.end()));
            assert(state.hooks == std::size(hook_names) && state.activation_enabled); ++cases;
        };
        exercise(std::vector<std::pair<std::string, std::string>>{}, bundle.image);
        for (const auto& profile : contract.equivalent_configs) exercise(profile, bundle.image);
        for (const auto& variant : contract.payload_variants) exercise(variant.config, variant.image);
        const auto overrides = contract.payload_variants.back().config;
        const auto config = config_text(contract, overrides);
        {
            Io io; rejected([&] { preflight_policy_view(bundle, "different-image", bundle.page_size, {}, io, release, config); }, io);
            Io duplicate; rejected([&] { preflight_policy_view(bundle, "different-image", bundle.page_size, btf,
                duplicate, release, config + config); }, duplicate);
            Io wrong_series; rejected([&] { preflight_policy_view(bundle, "different-image", bundle.page_size, btf,
                wrong_series, "unknown.0", config); }, wrong_series);
        }
        {
            auto bad = overrides;
            const auto required = std::find_if(contract.config.begin(), contract.config.end(), [&](const auto& pair) {
                return std::none_of(overrides.begin(), overrides.end(), [&](const auto& p) { return p.first == pair.first; });
            });
            assert(required != contract.config.end());
            bad.emplace_back(required->first, "unproved");
            Io io; rejected([&] { preflight_policy_view(bundle, "different-image", bundle.page_size, btf,
                io, release, config_text(contract, bad)); }, io);
            assert(io.events.empty());
        }
        {
            const auto saved = contract.functions.front().signature;
            contract.functions.front().signature = "invalid";
            Io io; rejected([&] { preflight_policy_view(bundle, "different-image", bundle.page_size, btf,
                io, release, config); }, io);
            contract.functions.front().signature = saved;
        }
        {
            auto saved = contract.payload_variants;
            std::vector<uint8_t> corrupt(saved.back().image.begin(), saved.back().image.end());
            corrupt[0] = 0;
            // Restrict the test to this profile so a prior equal candidate
            // cannot conceal a corrupt selected image.
            contract.payload_variants = {{corrupt, overrides}};
            Io io; rejected([&] { preflight_policy_view(bundle, "different-image", bundle.page_size, btf,
                io, release, config); }, io);
            // The exact reference image still uses its original payload.
            Io exact; native_entries(exact, bundle);
            preflight_policy_view(bundle, bundle.build_id, bundle.page_size, btf, exact, release, config);
            assert(!exact.allocations && !exact.hooks); ++cases;
            contract.payload_variants = saved;
        }
    }
    assert(tested);
    std::printf("config payload selection: %u cases passed (%u bundles)\n", cases, tested);
}
