// resetprop -- dynamic Android property API implementation.
//
#include "property_api.h"

#include "persist.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <vector>

#include <dlfcn.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace maplesu::payload::resetprop {
namespace {

constexpr const char* kFind = "__system_property_find";
constexpr const char* kFindMutable = "__system_property_find2";
constexpr const char* kReadCallback = "__system_property_read_callback";
constexpr const char* kReadClassic = "__system_property_read";
constexpr const char* kForeach = "__system_property_foreach";
constexpr const char* kSet = "__system_property_set";
constexpr const char* kUpdate = "__system_property_update";
constexpr const char* kUpdateNew = "__system_property_update2";
constexpr const char* kAdd = "__system_property_add";
constexpr const char* kAddNew = "__system_property_add2";
constexpr const char* kDelete = "__system_property_delete";
constexpr const char* kContext = "__system_property_get_context";
constexpr const char* kAreaSerial = "__system_property_area_serial";
constexpr const char* kAreaSerialNew = "__system_property_area_serial2";
constexpr const char* kWait = "__system_property_wait";
constexpr const char* kInit = "__system_properties_init";

template <typename Fn>
Fn resolve_symbol(const char* name) {
    void* symbol = ::dlsym(RTLD_DEFAULT, name);
    return reinterpret_cast<Fn>(symbol);
}

struct ReadCookie {
    std::string* key;
    std::string* value;
    uint32_t* serial;
};

void read_record_callback(void* cookie, const char* key, const char* value,
                          uint32_t serial) {
    auto* state = static_cast<ReadCookie*>(cookie);
    if (state->key != nullptr) state->key->assign((key != nullptr) ? key : "");
    if (state->value != nullptr) state->value->assign((value != nullptr) ? value : "");
    if (state->serial != nullptr) *state->serial = serial;
}

}  // namespace

PropertyApi::PropertyApi() { resolve(); }

PropertyApi& PropertyApi::instance() {
    static PropertyApi api;
    return api;
}

void PropertyApi::resolve() {
    find_ = resolve_symbol<FindFn>(kFind);
    find_mutable_ = resolve_symbol<FindMutableFn>(kFindMutable);
    if (find_mutable_ == nullptr) {
        find_mutable_ = reinterpret_cast<FindMutableFn>(find_);
    }
    read_callback_ = resolve_symbol<ReadCallbackFn>(kReadCallback);
    read_classic_ = resolve_symbol<ReadClassicFn>(kReadClassic);
    foreach_ = resolve_symbol<ForeachFn>(kForeach);
    set_ = resolve_symbol<SetFn>(kSet);
    update_ = resolve_symbol<UpdateFn>(kUpdateNew);
    if (update_ == nullptr) update_ = resolve_symbol<UpdateFn>(kUpdate);
    add_ = resolve_symbol<AddFn>(kAddNew);
    if (add_ == nullptr) add_ = resolve_symbol<AddFn>(kAdd);
    remove_ = resolve_symbol<DeleteFn>(kDelete);
    context_ = resolve_symbol<ContextFn>(kContext);
    area_serial_ = resolve_symbol<AreaSerialFn>(kAreaSerial);
    area_serial2_ = resolve_symbol<AreaSerialFn>(kAreaSerialNew);
    wait_ = resolve_symbol<WaitFn>(kWait);

    if (auto init = resolve_symbol<InitFn>(kInit); init != nullptr) {
        if (init() != 0) {
            // The reference applet reports this on its error stream once the area
            // could not be initialised; later calls then fail per property.
            std::fprintf(stderr, "resetprop: __system_properties_init error\n");
        }
    }
}

bool PropertyApi::read_record(const PropInfo* info, std::string& key,
                             std::string& value, uint32_t& serial) const {
    if (info == nullptr) return false;
    serial = info->serial;
    if (read_callback_ != nullptr) {
        ReadCookie cookie{&key, &value, &serial};
        read_callback_(info, read_record_callback, &cookie);
        return true;
    }
    if (read_classic_ != nullptr) {
        char name[kPropNameMax] = {};
        char buffer[kPropValueMax * 2] = {};
        read_classic_(info, name, buffer);
        key = name;
        value = buffer;
        serial = info->serial;
        return true;
    }
    return false;
}

bool PropertyApi::get_with_serial(const PropInfo* info, std::string& value,
                                  uint32_t& serial) const {
    std::string ignored_key;
    return read_record(info, ignored_key, value, serial);
}

bool PropertyApi::get(const char* key, std::string& value) const {
    if (key == nullptr) return false;
    const PropInfo* info = find(key);
    if (info == nullptr) return false;
    uint32_t serial = 0;
    return get_with_serial(info, value, serial);
}

const char* PropertyApi::context(const char* key) const {
    if (context_ == nullptr || key == nullptr) return nullptr;
    return context_(key);
}

bool PropertyApi::is_long(const PropInfo* info) const {
    if (info == nullptr) return false;
    return (info->serial & (kLongPropertyFlag | 0x00010000u)) != 0;
}

PropInfo* PropertyApi::find_mutable(const char* key) const {
    if (find_mutable_ == nullptr || key == nullptr) return nullptr;
    return find_mutable_(key);
}

const PropInfo* PropertyApi::find(const char* key) const {
    if (find_ == nullptr || key == nullptr) return nullptr;
    return find_(key);
}

void PropertyApi::for_each(PropForeachCallback callback, void* cookie) const {
    if (foreach_ == nullptr || callback == nullptr) return;
    foreach_(callback, cookie);
}

bool PropertyApi::set(const char* key, const char* value) const {
    if (set_ == nullptr || key == nullptr || value == nullptr) return false;
    return set_(key, value) == 0;
}

namespace {

struct RawAndroidPropInfo {
    uint32_t serial;
    char value[kPropValueMax];
    char name[1];
};

struct RawPropAreaHeader {
    uint32_t bytes_used;
    uint32_t serial;
    uint32_t magic;
    uint32_t version;
    uint32_t reserved[28];
};

struct RawTrieNode {
    uint32_t namelen;
    uint32_t prop;
    uint32_t left;
    uint32_t right;
    uint32_t children;
};

constexpr uint32_t kPropAreaMagic = 0x504f5250u;
constexpr uint32_t kPropAreaVersion = 0xfc6ed0abu;
constexpr uint32_t kAndroidLongFlag = 0x00010000u;

inline uint32_t align4(uint32_t v) { return (v + 3u) & ~3u; }

struct AreaTimestampGuard {
    std::string path;
    struct timespec times[2]{};
    bool valid = false;

    AreaTimestampGuard(const PropertyApi& api, const char* key) {
        const char* ctx = (key != nullptr) ? api.context(key) : nullptr;
        if (ctx != nullptr && *ctx != '\0') {
            path = std::string("/dev/__properties__/") + ctx;
            struct stat st {};
            if (::stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
                times[0] = st.st_atim;
                times[1] = st.st_mtim;
                valid = true;
            }
        }
    }

    ~AreaTimestampGuard() {
        if (valid) {
            (void)::utimensat(AT_FDCWD, path.c_str(), times, 0);
        }
    }
};

bool walk_live_high_water(const uint8_t* data, uint32_t limit, uint32_t& max_end) {
    if (limit < sizeof(RawTrieNode)) return false;
    const size_t max_words = (static_cast<size_t>(limit) >> 2) + 1u;
    std::vector<uint8_t> visited((max_words + 7u) >> 3, 0u);
    std::vector<uint32_t> stack;
    stack.reserve(64);
    visited[0] |= 1u;
    stack.push_back(0u);

    while (!stack.empty()) {
        const uint32_t offset = stack.back();
        stack.pop_back();
        if ((offset & 3u) != 0u || offset > limit || limit - offset < sizeof(RawTrieNode)) {
            return false;
        }
        RawTrieNode node{};
        std::memcpy(&node, data + offset, sizeof(node));
        if (node.namelen > limit) return false;
        const uint32_t raw_node_bytes = (node.namelen == 0u)
            ? static_cast<uint32_t>(sizeof(RawTrieNode))
            : (static_cast<uint32_t>(sizeof(RawTrieNode)) + node.namelen + 1u);
        if (raw_node_bytes > limit - offset ||
            raw_node_bytes > std::numeric_limits<uint32_t>::max() - 3u) {
            return false;
        }
        const uint32_t node_bytes = align4(raw_node_bytes);
        if (node_bytes > limit - offset) return false;
        if (offset + node_bytes > max_end) max_end = offset + node_bytes;

        if (node.prop != 0u) {
            if ((node.prop & 3u) != 0u || node.prop > limit || limit - node.prop <= 96u) {
                return false;
            }
            uint32_t serial = 0;
            std::memcpy(&serial, data + node.prop, sizeof(serial));
            const char* prop_name = reinterpret_cast<const char*>(data + node.prop + 96u);
            const size_t max_name = limit - (node.prop + 96u);
            const void* nul = std::memchr(prop_name, 0, max_name);
            if (nul == nullptr) return false;
            const uint32_t name_len = static_cast<uint32_t>(
                static_cast<const char*>(nul) - prop_name);
            const uint32_t raw_prop_end = node.prop + 96u + name_len + 1u;
            if (raw_prop_end > std::numeric_limits<uint32_t>::max() - 3u) return false;
            const uint32_t prop_end = align4(raw_prop_end);
            if (prop_end > limit) return false;
            if (prop_end > max_end) max_end = prop_end;

            if ((serial & kAndroidLongFlag) != 0u) {
                if (limit - node.prop < 64u) return false;
                uint32_t rel_long = 0;
                std::memcpy(&rel_long, data + node.prop + 4u + 56u, sizeof(rel_long));
                if (rel_long >= limit - node.prop) return false;
                const uint32_t long_off = node.prop + rel_long;
                const char* lval = reinterpret_cast<const char*>(data + long_off);
                const void* lnul = std::memchr(lval, 0, limit - long_off);
                if (lnul == nullptr) return false;
                const uint32_t llen = static_cast<uint32_t>(
                    static_cast<const char*>(lnul) - lval);
                const uint32_t raw_long_end = long_off + llen + 1u;
                if (raw_long_end > std::numeric_limits<uint32_t>::max() - 3u) return false;
                const uint32_t long_end = align4(raw_long_end);
                if (long_end > limit) return false;
                if (long_end > max_end) max_end = long_end;
            }
        }

        const uint32_t links[3] = {node.left, node.children, node.right};
        for (uint32_t child_off : links) {
            if (child_off == 0u) continue;
            if ((child_off & 3u) != 0u || child_off >= limit) return false;
            const size_t word_idx = static_cast<size_t>(child_off) >> 2;
            const uint8_t mask = static_cast<uint8_t>(1u << (word_idx & 7u));
            if ((visited[word_idx >> 3] & mask) != 0u) return false;
            visited[word_idx >> 3] |= mask;
            stack.push_back(child_off);
        }
    }
    return true;
}

void scrub_dirty_backup(const std::string& area_path) {
    if (area_path.empty()) return;
    const int fd = ::open(area_path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return;
    struct stat st {};
    const size_t min_bytes = sizeof(RawPropAreaHeader) + sizeof(RawTrieNode) + align4(kPropValueMax);
    if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_size >= static_cast<off_t>(min_bytes) && st.st_size <= 1024 * 1024) {
        const size_t total = static_cast<size_t>(st.st_size);
        void* mapped = ::mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (mapped != MAP_FAILED) {
            auto* hdr = static_cast<RawPropAreaHeader*>(mapped);
            const uint32_t capacity = static_cast<uint32_t>(total - sizeof(RawPropAreaHeader));
            if (hdr->magic == kPropAreaMagic && hdr->version == kPropAreaVersion &&
                hdr->bytes_used <= capacity && hdr->bytes_used >= sizeof(RawTrieNode) + align4(kPropValueMax) &&
                (__atomic_load_n(&hdr->serial, __ATOMIC_ACQUIRE) & 1u) == 0u) {
                auto* data = reinterpret_cast<uint8_t*>(mapped) + sizeof(RawPropAreaHeader);
                RawTrieNode root{};
                std::memcpy(&root, data, sizeof(root));
                if (root.left != 20u && root.right != 20u && root.children != 20u && root.prop != 20u) {
                    std::memset(data + sizeof(RawTrieNode), 0, kPropValueMax);
                }
            }
            ::munmap(mapped, total);
        }
    }
    ::close(fd);
}

void reclaim_area_tail(const std::string& area_path) {
    if (area_path.empty()) return;
    const int fd = ::open(area_path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return;
    struct stat st {};
    if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_size >= static_cast<off_t>(sizeof(RawPropAreaHeader) + sizeof(RawTrieNode)) &&
        st.st_size <= 1024 * 1024) {
        const size_t total = static_cast<size_t>(st.st_size);
        void* mapped = ::mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (mapped != MAP_FAILED) {
            auto* hdr = static_cast<RawPropAreaHeader*>(mapped);
            const uint32_t capacity = static_cast<uint32_t>(total - sizeof(RawPropAreaHeader));
            const uint32_t serial_before = __atomic_load_n(&hdr->serial, __ATOMIC_ACQUIRE);
            const uint32_t used_before = __atomic_load_n(&hdr->bytes_used, __ATOMIC_ACQUIRE);
            if ((serial_before & 1u) == 0u &&
                hdr->magic == kPropAreaMagic && hdr->version == kPropAreaVersion &&
                used_before <= capacity && used_before >= sizeof(RawTrieNode)) {
                auto* data = reinterpret_cast<uint8_t*>(mapped) + sizeof(RawPropAreaHeader);
                RawTrieNode root{};
                std::memcpy(&root, data, sizeof(root));
                const uint32_t min_base =
                    (root.left == 20u || root.right == 20u || root.children == 20u || root.prop == 20u)
                    ? static_cast<uint32_t>(sizeof(RawTrieNode))
                    : static_cast<uint32_t>(sizeof(RawTrieNode) + align4(kPropValueMax));
                uint32_t max_end = min_base <= used_before ? min_base : static_cast<uint32_t>(sizeof(RawTrieNode));
                if (walk_live_high_water(data, used_before, max_end) &&
                    max_end < used_before &&
                    __atomic_load_n(&hdr->serial, __ATOMIC_ACQUIRE) == serial_before &&
                    __atomic_load_n(&hdr->bytes_used, __ATOMIC_ACQUIRE) == used_before) {
                    std::memset(data + max_end, 0, used_before - max_end);
                    if (__atomic_load_n(&hdr->serial, __ATOMIC_ACQUIRE) == serial_before) {
                        uint32_t expected_used = used_before;
                        (void)__atomic_compare_exchange_n(
                            &hdr->bytes_used, &expected_used, max_end, false,
                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
                    }
                }
            }
            ::munmap(mapped, total);
        }
    }
    ::close(fd);
}

}  // namespace

bool PropertyApi::update(PropInfo* info, const char* value, size_t length) const {
    if (update_ == nullptr || info == nullptr || value == nullptr) return false;
    auto* raw = reinterpret_cast<RawAndroidPropInfo*>(info);
    AreaTimestampGuard ts_guard(*this, raw->name);
    if (update_(info, value, static_cast<uint32_t>(length)) != 0) return false;
    if (!is_long(info) && length < kPropValueMax) {
        if (length + 1u < kPropValueMax) {
            std::memset(raw->value + length + 1u, 0, kPropValueMax - (length + 1u));
        }
        if (std::strncmp(raw->name, "ro.", 3) == 0) {
            __atomic_store_n(&raw->serial, static_cast<uint32_t>(length) << 24, __ATOMIC_RELEASE);
        }
    } else if (is_long(info) && std::strncmp(raw->name, "ro.", 3) == 0) {
        const uint32_t high = raw->serial & 0xff000000u;
        __atomic_store_n(&raw->serial, high | kAndroidLongFlag, __ATOMIC_RELEASE);
    }
    if (ts_guard.valid) {
        scrub_dirty_backup(ts_guard.path);
    }
    return true;
}

bool PropertyApi::add(const char* key, const char* value, size_t length) const {
    if (add_ == nullptr || key == nullptr || value == nullptr) return false;
    AreaTimestampGuard ts_guard(*this, key);
    return add_(key, static_cast<uint32_t>(std::strlen(key)), value,
                static_cast<uint32_t>(length)) == 0;
}

bool PropertyApi::remove(const char* key, bool prune) const {
    if (remove_ == nullptr || key == nullptr) return false;
    AreaTimestampGuard ts_guard(*this, key);
    const bool ok = remove_(key, prune) == 0;
    if (ok && prune && ts_guard.valid) {
        scrub_dirty_backup(ts_guard.path);
        reclaim_area_tail(ts_guard.path);
    }
    return ok;
}

uint32_t PropertyApi::area_serial() const {
    if (area_serial2_ != nullptr) return area_serial2_();
    if (area_serial_ != nullptr) return area_serial_();
    return 0;
}

bool PropertyApi::wait_for_change(const PropInfo* info, uint32_t old_serial,
                                  uint32_t& new_serial) const {
    if (wait_ == nullptr) return false;
    uint32_t observed = old_serial;
    const int result = wait_(info, old_serial, &observed, nullptr);
    new_serial = observed;
    return result == 0;
}

namespace {

// Android implementation of the command-layer boundary: the dynamically resolved
// property area for the live map, and the persistent-property store for storage.
class AndroidPropertyBackend final : public PropertyBackend {
public:
    const PropInfo* find(const char* key) const override {
        return PropertyApi::instance().find(key);
    }
    PropInfo* find_mutable(const char* key) override {
        return PropertyApi::instance().find_mutable(key);
    }
    bool read(const PropInfo* info, std::string& key, std::string& value,
              uint32_t& serial) const override {
        return PropertyApi::instance().read_record(info, key, value, serial);
    }
    bool is_long(const PropInfo* info) const override {
        return PropertyApi::instance().is_long(info);
    }
    void for_each(PropForeachCallback callback, void* cookie) const override {
        PropertyApi::instance().for_each(callback, cookie);
    }
    bool set(const char* key, const char* value) override {
        return PropertyApi::instance().set(key, value);
    }
    bool update(PropInfo* info, const char* value, size_t length) override {
        return PropertyApi::instance().update(info, value, length);
    }
    bool add(const char* key, const char* value, size_t length) override {
        return PropertyApi::instance().add(key, value, length);
    }
    bool remove(const char* key, bool prune) override {
        return PropertyApi::instance().remove(key, prune);
    }
    const char* context(const char* key) const override {
        return PropertyApi::instance().context(key);
    }
    uint32_t area_serial() const override {
        return PropertyApi::instance().area_serial();
    }
    bool wait_for_change(const PropInfo* info, uint32_t old_serial,
                         uint32_t& new_serial) const override {
        return PropertyApi::instance().wait_for_change(info, old_serial, new_serial);
    }
    bool persist_get(const std::string& key, std::string& value) override {
        return store_.get(key, value);
    }
    bool persist_set(const std::string& key, const std::string& value) override {
        return store_.set(key, value);
    }
    bool persist_erase(const std::string& key) override {
        return store_.erase(key);
    }
    bool persist_all(std::vector<PersistentRecord>& records) override {
        return store_.for_each(records);
    }

private:
    PersistentStore store_;
};

}  // namespace

PropertyBackend& android_property_backend() {
    static AndroidPropertyBackend backend;
    return backend;
}

}  // namespace maplesu::payload::resetprop
