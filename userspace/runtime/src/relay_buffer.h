#pragma once

#include <algorithm>
#include <string>

namespace maplesu {
class RelayBuffer {
public:
    static constexpr size_t limit = 65536;
    size_t size() const { return bytes_.size() - consumed_; }
    bool empty() const { return size() == 0; }
    bool full() const { return size() >= limit; }
    const char* data() const { return bytes_.data() + consumed_; }
    void append(const char* data, size_t size) { bytes_.append(data, size); }
    void push_back(char byte) { bytes_.push_back(byte); }
    void clear() { bytes_.clear(); consumed_ = 0; }
    void consume(size_t size) {
        consumed_ += std::min(size, this->size());
        if (empty()) clear();
        else if (consumed_ >= 4096 && consumed_ >= bytes_.size() - consumed_) {
            bytes_.erase(0, consumed_);
            consumed_ = 0;
        }
    }

private:
    std::string bytes_;
    size_t consumed_ = 0;
};
}
