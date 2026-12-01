#pragma once

#include <array>
#include <cstdint>

#include "crypto/identity.h"
#include "protocol/message.h"

namespace crypto {

// Constructs and verifies the signed HELLO handshake exchange and derives
// the session key for the encrypted stream (forward-secret X25519 + Ed25519).
class Handshake {
public:
    // Build our HELLO: fresh ephemeral X25519 key, signature over the
    // handshake bytes using our identity secret key. Times out after
    // `max_timestamp_skew` seconds. Returns the ephemeral key pair so the
    // caller can complete the X25519 key exchange.
    static bool makeHello(const KeyPair& identity,
        std::array<uint8_t, 32>& eph_priv_out, std::array<uint8_t, 32>& eph_pub_out,
        protocol::HelloMsg& out);

    // Verify a received HELLO: valid signature by the given identity key,
    // fresh timestamp (<= skew seconds old), and protocol version supported.
    static bool verifyHello(const protocol::HelloMsg& in,
        const std::array<uint8_t, PUBKEY_LEN>& expected_identity,
        int max_timestamp_skew_secs, std::array<uint8_t, 32>& eph_pub_out);

    // X25519(our ephemeral private, their ephemeral public) -> SHA-256.
    static bool deriveSessionKey(const std::array<uint8_t, 32>& eph_priv,
        const std::array<uint8_t, 32>& peer_eph_pub,
        std::array<uint8_t, 32>& session_key);
};

}  // namespace crypto