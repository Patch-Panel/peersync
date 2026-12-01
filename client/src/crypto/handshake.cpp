#include "handshake.h"

#include <chrono>

#include <sodium.h>

#include "util/buffer.h"
#include "util/sha256.h"

namespace crypto {

bool Handshake::makeHello(const KeyPair& identity,
    std::array<uint8_t, 32>& eph_priv_out, std::array<uint8_t, 32>& eph_pub_out,
    protocol::HelloMsg& out) {
    if (crypto_box_keypair(eph_pub_out.data(), eph_priv_out.data()) != 0) {
        return false;
    }

    out.version = protocol::PROTOCOL_VERSION;
    out.capabilities = 0;
    out.timestamp = static_cast<uint64_t>(std::time(nullptr));
    out.identity_pub = identity.public_;
    out.eph_pub = eph_pub_out;

    const auto signed_bytes = protocol::helloSignedBytes(out);
    if (!sign(identity.secret, signed_bytes.data(), signed_bytes.size(), out.signature)) {
        return false;
    }
    return true;
}

bool Handshake::verifyHello(const protocol::HelloMsg& in,
    const std::array<uint8_t, PUBKEY_LEN>& expected_identity,
    int max_timestamp_skew_secs, std::array<uint8_t, 32>& eph_pub_out) {
    if (in.version != protocol::PROTOCOL_VERSION) return false;
    if (in.identity_pub != expected_identity) return false;

    const auto signed_bytes = protocol::helloSignedBytes(in);
    if (!verify(in.identity_pub, signed_bytes.data(), signed_bytes.size(), in.signature)) {
        return false;
    }

    const auto now = std::time(nullptr);
    const int64_t age = static_cast<int64_t>(now) - static_cast<int64_t>(in.timestamp);
    if (age < 0 || age > max_timestamp_skew_secs) return false;

    eph_pub_out = in.eph_pub;
    return true;
}

bool Handshake::deriveSessionKey(const std::array<uint8_t, 32>& eph_priv,
    const std::array<uint8_t, 32>& peer_eph_pub,
    std::array<uint8_t, 32>& session_key) {
    unsigned char shared[crypto_scalarmult_BYTES];
    if (crypto_scalarmult(shared, eph_priv.data(), peer_eph_pub.data()) != 0) {
        return false;
    }
    session_key = util::Sha256::ofString(std::string(
        reinterpret_cast<const char*>(shared), crypto_scalarmult_BYTES));
    return true;
}

}  // namespace crypto