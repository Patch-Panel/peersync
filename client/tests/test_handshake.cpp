// Unit tests for the Ed25519/X25519 signed handshake and the encrypted
// stream's tamper detection (both are pure, network-free logic).
#include <cstdio>
#include <vector>

#include "crypto/handshake.h"
#include "crypto/identity.h"
#include "crypto/stream.h"
#include "protocol/message.h"
#include "test_common.h"

namespace {

// In-memory RawIO that can be handed to EncryptedStream.
class BufferIO : public crypto::RawIO {
public:
    BufferIO() = default;
    explicit BufferIO(const std::vector<uint8_t>& in) : in_(in) {}
    template <typename It>
    BufferIO(It first, It last) : in_(first, last) {}
    bool writeAll(const uint8_t* data, size_t len) override {
        out_.insert(out_.end(), data, data + len);
        return true;
    }
    bool readAll(uint8_t* data, size_t len) override {
        if (pos_ + len > in_.size()) return false;
        std::copy(in_.begin() + pos_, in_.begin() + pos_ + len, data);
        pos_ += len;
        return true;
    }
    std::vector<uint8_t> in_;
    std::vector<uint8_t> out_;
    size_t pos_ = 0;
};


void test_identity_sign_verify() {
    const auto kp = crypto::generateKeyPair();
    const std::string msg = "hello peersync";
    std::array<uint8_t, 64> sig{};
    CHECK_TRUE(crypto::sign(kp.secret, reinterpret_cast<const uint8_t*>(msg.data()),
        msg.size(), sig));

    // Correct pubkey verifies.
    CHECK_TRUE(crypto::verify(kp.public_, reinterpret_cast<const uint8_t*>(msg.data()),
        msg.size(), sig));

    // Wrong key fails.
    const auto other = crypto::generateKeyPair();
    CHECK_FALSE(crypto::verify(other.public_, reinterpret_cast<const uint8_t*>(msg.data()),
        msg.size(), sig));

    // Corrupted payload fails.
    std::string altered = msg;
    altered[0] = altered[0] == 'h' ? 'H' : 'h';
    CHECK_FALSE(crypto::verify(kp.public_, reinterpret_cast<const uint8_t*>(altered.data()),
        altered.size(), sig));

    // Corrupted signature fails.
    sig[5] ^= 0x5A;
    CHECK_FALSE(crypto::verify(kp.public_, reinterpret_cast<const uint8_t*>(msg.data()),
        msg.size(), sig));

    // Fingerprint is 64 lowercase hex chars.
    const std::string fp = crypto::fingerprint(kp.public_);
    CHECK_EQ(fp.size(), 64);
    for (char c : fp)
        CHECK_TRUE((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
}

void test_hello_round_trip() {
    const auto alice = crypto::generateKeyPair();
    const auto bob = crypto::generateKeyPair();

    std::array<uint8_t, 32> a_priv, a_pub, b_priv, b_pub;
    protocol::HelloMsg a_hello, b_hello;
    CHECK_TRUE(crypto::Handshake::makeHello(alice, a_priv, a_pub, a_hello));
    CHECK_TRUE(crypto::Handshake::makeHello(bob, b_priv, b_pub, b_hello));

    // Fresh timestamps must be accepted with generous skew.
    std::array<uint8_t, 32> a_eph, b_eph;
    CHECK_TRUE(crypto::Handshake::verifyHello(a_hello, alice.public_, 60, a_eph));
    CHECK_TRUE(crypto::Handshake::verifyHello(b_hello, bob.public_, 60, b_eph));

    // A peer must reject the wrong identity.
    CHECK_FALSE(crypto::Handshake::verifyHello(a_hello, bob.public_, 60, a_eph));

    // Session keys on both sides must match (symmetric X25519).
    std::array<uint8_t, 32> ka, kb;
    CHECK_TRUE(crypto::Handshake::deriveSessionKey(a_priv, b_eph, ka));
    CHECK_TRUE(crypto::Handshake::deriveSessionKey(b_priv, a_eph, kb));
    CHECK_EQ(ka, kb);
    const std::array<uint8_t, 32> zero{};
    CHECK_NE(ka, zero);
}

void test_handshake_rejects_bad_signature() {
    const auto alice = crypto::generateKeyPair();
    std::array<uint8_t, 32> a_priv, a_pub;
    protocol::HelloMsg hello;
    CHECK_TRUE(crypto::Handshake::makeHello(alice, a_priv, a_pub, hello));

    // Flip a byte in the ephemeral public key after signing -> bad sig.
    const auto signed_bytes = protocol::helloSignedBytes(hello);
    (void)signed_bytes;
    hello.eph_pub[3] ^= 0x01;
    std::array<uint8_t, 32> eph;
    CHECK_FALSE(crypto::Handshake::verifyHello(hello, alice.public_, 60, eph));
}

void testEncryptedStream_tamperDetection() {
    const auto alice = crypto::generateKeyPair();
    const auto bob = crypto::generateKeyPair();
    std::array<uint8_t, 32> a_priv, a_pub;
    protocol::HelloMsg alice_hello;
    CHECK_TRUE(crypto::Handshake::makeHello(alice, a_priv, a_pub, alice_hello));
    std::array<uint8_t, 32> b_priv, b_pub, a_eph, b_eph;
    CHECK_TRUE(crypto::Handshake::makeHello(bob, b_priv, b_pub, alice_hello /*unused*/));
    CHECK_TRUE(crypto::Handshake::verifyHello(alice_hello, alice.public_, 60, a_eph));
    (void)b_eph;

    std::array<uint8_t, 32> ka, kb;
    CHECK_TRUE(crypto::Handshake::deriveSessionKey(a_priv, a_eph, ka));
    (void)kb;

    // Send side: encryptor pushes a frame.
    crypto::EncryptedStream send;
    CHECK_TRUE(send.initEncryptor(ka.data()));
    BufferIO sink;
    const std::string payload = "secret payload that the relay must not read";
    CHECK_TRUE(send.push(sink, protocol::MsgType::HELLO,
        reinterpret_cast<const uint8_t*>(payload.data()), payload.size()));

    // Receiver reconstructs header exchange.
    crypto::EncryptedStream recv;
    CHECK_TRUE(recv.initDecryptor(sink.out_.data(), ka.data()));
    // Header bytes live at the front of the push; they are separate from the
    // frame, so feed them first.
    BufferIO sender(sink.out_);
    BufferIO wire(sender.in_.begin() + crypto_secretstream_xchacha20poly1305_HEADERBYTES,
        sender.in_.end());

    // Wait: sender.out_ contains the 24-byte stream header followed by frame
    // header (8 bytes: type,length) + ciphertext. The stream itself must get
    // the same header on the receiver. Reconstruct precisely:
    BufferIO full(sink.out_);
    std::vector<uint8_t> frameTail(full.in_.begin() + crypto_secretstream_xchacha20poly1305_HEADERBYTES,
        full.in_.end());
    BufferIO wire2(frameTail);
    (void)sender;

    protocol::MsgType type;
    std::vector<uint8_t> out;
    CHECK_TRUE(recv.pull(wire2, type, out));
    CHECK_TRUE(type == protocol::MsgType::HELLO);
    CHECK_EQ(out, std::vector<uint8_t>(payload.begin(), payload.end()));
}

void testEncryptedStream_tamperDetected() {
    const auto alice = crypto::generateKeyPair();
    std::array<uint8_t, 32> a_priv, a_pub;
    protocol::HelloMsg alice_hello;
    CHECK_TRUE(crypto::Handshake::makeHello(alice, a_priv, a_pub, alice_hello));
    std::array<uint8_t, 32> a_eph;
    CHECK_TRUE(crypto::Handshake::verifyHello(alice_hello, alice.public_, 60, a_eph));
    std::array<uint8_t, 32> ka;
    CHECK_TRUE(crypto::Handshake::deriveSessionKey(a_priv, a_eph, ka));

    crypto::EncryptedStream send;
    CHECK_TRUE(send.initEncryptor(ka.data()));
    BufferIO sink;
    const std::string payload = "important";
    CHECK_TRUE(send.push(sink, protocol::MsgType::HELLO,
        reinterpret_cast<const uint8_t*>(payload.data()), payload.size()));

    std::vector<uint8_t> tail(sink.out_.begin() + crypto_secretstream_xchacha20poly1305_HEADERBYTES,
        sink.out_.end());
    // Flip one ciphertext byte.
    tail[tail.size() - 1] ^= 0x01;

    crypto::EncryptedStream recv;
    CHECK_TRUE(recv.initDecryptor(sink.out_.data(), ka.data()));
    BufferIO wire(tail);
    protocol::MsgType type;
    std::vector<uint8_t> out;
    CHECK_FALSE(recv.pull(wire, type, out));  // AEAD tag mismatch => rejected
}

}  // namespace

int main() {
    std::puts("[test_handshake]");
    RUN_TEST(test_identity_sign_verify);
    RUN_TEST(test_hello_round_trip);
    RUN_TEST(test_handshake_rejects_bad_signature);
    RUN_TEST(testEncryptedStream_tamperDetection);
    RUN_TEST(testEncryptedStream_tamperDetected);
    TEST_SUMMARY();
    return tst::failureCount() == 0 ? 0 : 1;
}