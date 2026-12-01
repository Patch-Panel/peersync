#pragma once

#include <array>
#include <cstdint>
#include <set>
#include <string>
#include <vector>

#include "crypto/identity.h"

namespace crypto {

// Local store of trusted peer identity keys (public keys whose fingerprints
// were verified out of band). One hex fingerprint per line in a file with
// 0600 permissions.
class TrustedPeers {
public:
    explicit TrustedPeers(std::string store_path);

    bool load();
    bool save() const;

    bool isTrusted(const std::array<uint8_t, PUBKEY_LEN>& pub) const;
    bool add(const std::array<uint8_t, PUBKEY_LEN>& pub);
    bool remove(const std::array<uint8_t, PUBKEY_LEN>& pub);
    std::vector<std::array<uint8_t, PUBKEY_LEN>> list() const;
    size_t size() const { return keys_.size(); }

    const std::string& storePath() const { return store_path_; }

private:
    std::string store_path_;
    std::set<std::array<uint8_t, PUBKEY_LEN>> keys_;
};

}  // namespace crypto