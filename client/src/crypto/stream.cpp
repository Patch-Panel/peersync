#include "stream.h"

#include <stdexcept>

namespace crypto {

bool EncryptedStream::initEncryptor(const uint8_t session_key[32]) {
    if (crypto_secretstream_xchacha20poly1305_init_push(&state_, header_,
            session_key) != 0) {
        return false;
    }
    push_side_ = true;
    initialized_ = true;
    return true;
}

bool EncryptedStream::initDecryptor(const uint8_t* header,
    const uint8_t session_key[32]) {
    if (crypto_secretstream_xchacha20poly1305_init_pull(&state_, header,
            session_key) != 0) {
        return false;
    }
    push_side_ = false;
    initialized_ = true;
    return true;
}

bool EncryptedStream::push(RawIO& out, protocol::MsgType type, const uint8_t* payload,
    size_t len) {
    if (!initialized_) return false;
    if (payload == nullptr && len > 0) return false;

    // Plaintext frame header: type + payload length for the receiver.
    uint8_t hdr[8];
    hdr[0] = static_cast<uint8_t>((static_cast<uint32_t>(type) >> 24) & 0xFF);
    hdr[1] = static_cast<uint8_t>((static_cast<uint32_t>(type) >> 16) & 0xFF);
    hdr[2] = static_cast<uint8_t>((static_cast<uint32_t>(type) >> 8) & 0xFF);
    hdr[3] = static_cast<uint8_t>(static_cast<uint32_t>(type) & 0xFF);
    hdr[4] = static_cast<uint8_t>((len >> 24) & 0xFF);
    hdr[5] = static_cast<uint8_t>((len >> 16) & 0xFF);
    hdr[6] = static_cast<uint8_t>((len >> 8) & 0xFF);
    hdr[7] = static_cast<uint8_t>(len & 0xFF);

    // Encrypt the payload as one stream message.
    std::vector<uint8_t> cipher(len + 64);
    unsigned long long clen = 0;
    int rc = crypto_secretstream_xchacha20poly1305_push(
        &state_, cipher.data(), &clen, payload, len, nullptr, 0,
        crypto_secretstream_xchacha20poly1305_TAG_PUSH);
    if (rc != 0) return false;

    bool ok = out.writeAll(hdr, 8) && out.writeAll(cipher.data(), clen);
    return ok;
}

bool EncryptedStream::pull(RawIO& in, protocol::MsgType& type,
    std::vector<uint8_t>& payload) {
    if (!initialized_) return false;

    uint8_t hdr[8];
    if (!in.readAll(hdr, 8)) return false;

    util::Reader hr(hdr, 8);
    uint32_t t = 0, len = 0;
    if (!hr.getU32(t) || !hr.getU32(len)) return false;
    if (len > protocol::MAX_FRAME_SIZE) return false;

    const size_t cipher_len = protocol::encryptedLen(len);
    std::vector<uint8_t> cipher(cipher_len);
    if (!in.readAll(cipher.data(), cipher_len)) return false;

    payload.resize(len);
    unsigned long long mlen = 0;
    int rc = crypto_secretstream_xchacha20poly1305_pull(
        &state_, payload.data(), &mlen, nullptr, cipher.data(), cipher_len,
        nullptr, 0);
    if (rc != 0) return false;  // tag mismatch => tampered or out of order
    if (mlen != len) return false;
    payload.resize(mlen);

    type = static_cast<protocol::MsgType>(t);
    return true;
}

}  // namespace crypto