#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <sodium.h>

#include "protocol/message.h"

namespace crypto {

// Abstract byte sink/source used by EncryptedStream. Implementations wrap a
// socket (or a test buffer).
class RawIO {
public:
    virtual ~RawIO() = default;

    // Writes exactly len bytes (looping on partial writes). False on error.
    virtual bool writeAll(const uint8_t* data, size_t len) = 0;

    // Reads exactly len bytes. False on error or a clean half-close.
    virtual bool readAll(uint8_t* data, size_t len) = 0;
};

// End-to-end encrypted stream on top of libsodium's crypto_secretstream
// (XChaCha20-Poly1305). All frames are encrypted between the two peers; the
// relay and rendezvous server only see ciphertext.
//
// On the wire, each encrypted frame is:
//   8-byte frame header (type, payload length) | ciphertext(payload)
// The 8-byte header itself is not encrypted (this leaks message type and size,
// which is a documented, acceptable metadata limitation), but every byte of
// the payload is protected by AEAD and tamper detection.
class EncryptedStream {
public:
    EncryptedStream() = default;
    ~EncryptedStream() = default;
    EncryptedStream(const EncryptedStream&) = delete;
    EncryptedStream& operator=(const EncryptedStream&) = delete;
    EncryptedStream(EncryptedStream&& other) noexcept { *this = std::move(other); }
    EncryptedStream& operator=(EncryptedStream&& other) noexcept {
        std::memcpy(&state_, &other.state_, sizeof(state_));
        std::memcpy(header_, other.header_, sizeof(header_));
        push_side_ = other.push_side_;
        initialized_ = other.initialized_;
        return *this;
    }

    // Init as the encryptor for a fresh connection. Generates a stream header
    // that must be sent to the peer before the first push().
    bool initEncryptor(const uint8_t session_key[32]);

    // Init as the decryptor after receiving the 24-byte stream header.
    bool initDecryptor(const uint8_t* header, const uint8_t session_key[32]);

    const uint8_t* header() const { return header_; }

    // Push one frame. `out` receives the plain 8-byte header followed by the
    // ciphertext. Returns false on internal error.
    bool push(RawIO& out, protocol::MsgType type, const uint8_t* payload, size_t len);

    // Pull one frame. Reads the header then the ciphertext and verifies the
    // AEAD tag. Returns false on error, half-close, or a tampered message.
    bool pull(RawIO& in, protocol::MsgType& type, std::vector<uint8_t>& payload);

private:
    crypto_secretstream_xchacha20poly1305_state state_{};
    uint8_t header_[crypto_secretstream_xchacha20poly1305_HEADERBYTES]{};
    bool push_side_ = false;
    bool initialized_ = false;
};

}  // namespace crypto