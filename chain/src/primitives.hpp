#pragma once

#include <cstdint>

#include "pqc/bytes.hpp"

namespace nq {

inline void put_u32_le(Bytes& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}

inline void put_u64_le(Bytes& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}

inline void put_u32_be(Bytes& out, uint32_t v) {
    for (int i = 3; i >= 0; --i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}

inline void put_u64_be(Bytes& out, uint64_t v) {
    for (int i = 7; i >= 0; --i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}

inline uint32_t get_u32_le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t get_u64_le(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

inline uint32_t get_u32_be(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

inline uint64_t get_u64_be(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

// Strict little-endian reader over an untrusted byte buffer (P2P decoding).
struct ByteReader {
    const uint8_t* data = nullptr;
    size_t size = 0;
    size_t pos = 0;

    explicit ByteReader(const Bytes& b) : data(b.data()), size(b.size()) {}

    size_t left() const { return pos <= size ? size - pos : 0; }
    bool done() const { return pos == size; }

    bool u32_le(uint32_t& v) {
        if (left() < 4) return false;
        v = get_u32_le(data + pos);
        pos += 4;
        return true;
    }

    bool u64_le(uint64_t& v) {
        if (left() < 8) return false;
        v = get_u64_le(data + pos);
        pos += 8;
        return true;
    }

    bool fixed(size_t n, Bytes& out) {
        if (n > left()) return false;
        out.assign(data + pos, data + pos + n);
        pos += n;
        return true;
    }
};

}  // namespace nq
