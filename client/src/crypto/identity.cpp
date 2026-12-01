#include "identity.h"

#include <cstring>

#include "util/buffer.h"

namespace crypto {

KeyPair generateKeyPair() {
    KeyPair kp;
    if (crypto_sign_keypair(kp.public_.data(), kp.secret.data()) != 0) return {};
    return kp;
}

bool sign(const std::array<uint8_t, SECRETKEY_LEN>& secret, const uint8_t* msg,
    size_t mlen, std::array<uint8_t, 64>& sig) {
    unsigned long long siglen = 0;
    if (crypto_sign_detached(sig.data(), &siglen, msg, mlen, secret.data()) != 0)
        return false;
    return siglen == 64;
}

bool verify(const std::array<uint8_t, PUBKEY_LEN>& pub, const uint8_t* msg,
    size_t mlen, const std::array<uint8_t, 64>& sig) {
    return crypto_sign_verify_detached(sig.data(), msg, mlen, pub.data()) == 0;
}

std::string fingerprint(const std::array<uint8_t, PUBKEY_LEN>& pub) {
    return util::toHex(pub);
}

}  // namespace crypto