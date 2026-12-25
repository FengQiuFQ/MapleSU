#include "../src/relay_buffer.h"
#include <cassert>
#include <cstdio>

int main() {
    maplesu::RelayBuffer buffer;
    assert(buffer.empty() && !buffer.full());
    const std::string source(maplesu::RelayBuffer::limit, 'x');
    buffer.append(source.data(), source.size());
    assert(buffer.full());
    const char* start = buffer.data();
    buffer.consume(7);
    assert(buffer.data() == start + 7 && buffer.size() == source.size() - 7);
    buffer.clear();
    std::string expected;
    for (size_t step = 0; step < 10000; ++step) {
        const std::string next((step * 17) % 1024, static_cast<char>(step));
        buffer.append(next.data(), next.size());
        expected.append(next);
        const size_t count = std::min(expected.size(), (step * 37) % 2048);
        buffer.consume(count);
        expected.erase(0, count);
        assert(buffer.size() == expected.size());
        assert(std::string(buffer.data(), buffer.size()) == expected);
    }
    buffer.consume(buffer.size() + 42);
    assert(buffer.empty());
    buffer.append("abc", 3);
    buffer.consume(1);
    buffer.push_back(4);
    assert(std::string(buffer.data(), buffer.size()) == std::string("bc\4", 3));
    buffer.clear();
    buffer.push_back(4);
    assert(buffer.size() == 1 && buffer.data()[0] == 4);
    buffer.consume(0);
    assert(buffer.size() == 1);
    buffer.consume(1);
    assert(buffer.empty());
    std::puts("relay buffer ok");
}
