#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <sodium.h>

namespace util {

// Incremental SHA-256 built on libsodium's stateful primitive (crypto_hash).
class Sha256 {
public:
    Sha256() { crypto_hash_sha256_init(&state_); }
    ~Sha256() = default;
    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;

    void update(const uint8_t* data, size_t len) {
        crypto_hash_sha256_update(&state_, data, len);
    }
    void update(const std::string& s) {
        update(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    }

    std::array<uint8_t, 32> finish() {
        std::array<uint8_t, 32> out{};
        crypto_hash_sha256_final(&state_, out.data());
        crypto_hash_sha256_init(&state_);
        return out;
    }

    static std::array<uint8_t, 32> ofString(const std::string& s) {
        Sha256 h;
        h.update(s);
        return h.finish();
    }

private:
    crypto_hash_sha256_state state_;
};

// Reads a file incrementally and returns its SHA-256 digest and size.
struct HashResult {
    std::array<uint8_t, 32> digest{};
    uint64_t size{0};
    bool ok{false};
};

// Hash a file without loading it fully into memory. Empty result on failure.
HashResult hashFile(const std::string& path, size_t chunk_bytes = 256 * 1024);

}  // namespace util