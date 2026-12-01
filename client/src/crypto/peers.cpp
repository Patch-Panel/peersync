#include "peers.h"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <stdexcept>
#include <sys/stat.h>

#include "util/buffer.h"

namespace crypto {

TrustedPeers::TrustedPeers(std::string store_path) : store_path_(std::move(store_path)) {}

bool TrustedPeers::load() {
    keys_.clear();
    FILE* f = std::fopen(store_path_.c_str(), "r");
    if (!f) return false;
    char line[512];
    while (std::fgets(line, sizeof(line), f)) {
        std::string s(line);
        while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
        if (s.empty()) continue;
        std::array<uint8_t, PUBKEY_LEN> key{};
        if (util::fromHex(s, key)) keys_.insert(key);
    }
    std::fclose(f);
    return true;
}

bool TrustedPeers::save() const {
    std::filesystem::create_directories(std::filesystem::path(store_path_).parent_path());
    FILE* f = std::fopen(store_path_.c_str(), "w");
    if (!f) return false;
    for (const auto& k : keys_) std::fprintf(f, "%s\n", util::toHex(k).c_str());
    std::fflush(f);
    std::fclose(f);
    // 0600 permissions.
    ::chmod(store_path_.c_str(), 0600);
    return true;
}

bool TrustedPeers::isTrusted(const std::array<uint8_t, PUBKEY_LEN>& pub) const {
    return keys_.find(pub) != keys_.end();
}

bool TrustedPeers::add(const std::array<uint8_t, PUBKEY_LEN>& pub) {
    return keys_.insert(pub).second;
}

bool TrustedPeers::remove(const std::array<uint8_t, PUBKEY_LEN>& pub) {
    return keys_.erase(pub) > 0;
}

std::vector<std::array<uint8_t, PUBKEY_LEN>> TrustedPeers::list() const {
    std::vector<std::array<uint8_t, PUBKEY_LEN>> out;
    out.reserve(keys_.size());
    for (const auto& k : keys_) out.push_back(k);
    return out;
}

}  // namespace crypto