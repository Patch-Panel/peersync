#pragma once

#include <array>
#include <cstdint>
#include <string>

#include <sodium.h>

namespace crypto {

constexpr size_t PUBKEY_LEN = crypto_sign_PUBLICKEYBYTES;   // 32
constexpr size_t SECRETKEY_LEN = crypto_sign_SECRETKEYBYTES;  // 64

struct KeyPair {
    std::array<uint8_t, SECRETKEY_LEN> secret{};
    std::array<uint8_t, PUBKEY_LEN> public_{};
};

// Generate a new Ed25519 identity key pair.
KeyPair generateKeyPair();

// Sign msg with the secret key; result is detached (64 bytes).
bool sign(const std::array<uint8_t, SECRETKEY_LEN>& secret,
    const uint8_t* msg, size_t mlen, std::array<uint8_t, 64>& sig);

// Verify a detached signature. Returns false on bad signature.
bool verify(const std::array<uint8_t, PUBKEY_LEN>& pub, const uint8_t* msg,
    size_t mlen, const std::array<uint8_t, 64>& sig);

// Human readable fingerprint: 64 lowercase hex chars.
std::string fingerprint(const std::array<uint8_t, PUBKEY_LEN>& pub);

}  // namespace crypto