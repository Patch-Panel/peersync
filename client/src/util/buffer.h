#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace util {

// Big-endian byte serialization used by the protocol layer and crypto helpers.

class Writer {
public:
    Writer() = default;

    void putU8(uint8_t v) { data_.push_back(v); }
    void putU16(uint16_t v) { data_.push_back(static_cast<uint8_t>(v >> 8));
        data_.push_back(static_cast<uint8_t>(v & 0xFF)); }
    void putU32(uint32_t v) { putU16(static_cast<uint16_t>(v >> 16));
        putU16(static_cast<uint16_t>(v & 0xFFFF)); }
    void putU64(uint64_t v) { putU32(static_cast<uint32_t>(v >> 32));
        putU32(static_cast<uint32_t>(v & 0xFFFFFFFFU)); }
    void putBytes(const void* p, size_t n) {
        const auto* b = static_cast<const uint8_t*>(p);
        data_.insert(data_.end(), b, b + n);
    }
    void putString(const std::string& s) {
        if (s.size() > 0xFFFF) throw std::runtime_error("string too long");
        putU16(static_cast<uint16_t>(s.size()));
        putBytes(s.data(), s.size());
    }
    void putHash(const std::array<uint8_t, 32>& h) { putBytes(h.data(), h.size()); }

    const std::vector<uint8_t>& data() const { return data_; }
    void clear() { data_.clear(); }
    size_t size() const { return data_.size(); }

private:
    std::vector<uint8_t> data_;
};

class Reader {
public:
    Reader(const uint8_t* data, size_t size) : data_(data), size_(size) {}

    bool getU8(uint8_t& out) {
        if (pos_ + 1 > size_) return false;
        out = data_[pos_++];
        return true;
    }
    bool getU16(uint16_t& out) {
        uint8_t b[2];
        if (!getBytes(b, 2)) return false;
        out = static_cast<uint16_t>((b[0] << 8) | b[1]);
        return true;
    }
    bool getU32(uint32_t& out) {
        uint8_t b[4];
        if (!getBytes(b, 4)) return false;
        out = (static_cast<uint32_t>(b[0]) << 24) | (static_cast<uint32_t>(b[1]) << 16) |
            (static_cast<uint32_t>(b[2]) << 8) | static_cast<uint32_t>(b[3]);
        return true;
    }
    bool getU64(uint64_t& out) {
        uint8_t b[8];
        if (!getBytes(b, 8)) return false;
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | b[i];
        out = v;
        return true;
    }
    bool getBytes(void* p, size_t n) {
        if (pos_ + n > size_) return false;
        std::memcpy(p, data_ + pos_, n);
        pos_ += n;
        return true;
    }
    bool getString(std::string& out) {
        uint16_t len;
        if (!getU16(len)) return false;
        if (len == 0) { out.clear(); return true; }
        out.resize(len);
        if (!getBytes(out.data(), len)) return false;
        return true;
    }
    bool getHash(std::array<uint8_t, 32>& h) {
        if (remaining() < 32) return false;
        getBytes(h.data(), 32);
        return true;
    }

    size_t remaining() const { return size_ - pos_; }
    bool atEnd() const { return pos_ >= size_; }
    size_t pos() const { return pos_; }

private:
    const uint8_t* data_;
    size_t size_;
    size_t pos_ = 0;
};

inline std::string toHex(const std::array<uint8_t, 32>& bytes) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (uint8_t b : bytes) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0x0F]);
    }
    return out;
}

template <size_t N>
std::string toHex(const std::array<uint8_t, N>& bytes) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(N * 2);
    for (uint8_t b : bytes) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0x0F]);
    }
    return out;
}

inline bool fromHex(const std::string& hex, std::array<uint8_t, 32>& bytes) {
    if (hex.size() != 64) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < 32; ++i) {
        int hi = nibble(hex[2 * i]);
        int lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        bytes[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

inline std::string toHex(const std::vector<uint8_t>& bytes) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0x0F]);
    }
    return out;
}

}  // namespace util