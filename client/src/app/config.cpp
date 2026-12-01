#include "config.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>

#include <sys/stat.h>
#include <unistd.h>

#include "crypto/identity.h"
#include "util/buffer.h"

namespace app {

namespace fs = std::filesystem;

std::string configDir() {
    if (const char* env = std::getenv("PEERSYNC_CONFIG_DIR")) {
        return env;
    }
    if (const char* home = std::getenv("HOME")) {
        return std::string(home) + "/.config/peersync";
    }
    return ".peersync-config";
}

std::string identityPath() { return configDir() + "/identity.key"; }
std::string peersPath() { return configDir() + "/peers.trusted"; }
std::string rendezvousHost() {
    if (const char* env = std::getenv("PEERSYNC_RENDEZVOUS_HOST")) return env;
    return "::1";
}
std::string rendezvousPort() {
    if (const char* env = std::getenv("PEERSYNC_RENDEZVOUS_PORT")) return env;
    return "8000";
}

crypto::KeyPair loadOrCreateIdentity() {
    crypto::KeyPair kp;
    // Stored as: 32-byte public key followed by 64-byte secret key (96 bytes).
    constexpr size_t kSize = 32 + 64;
    {
        std::ifstream in(identityPath(), std::ios::binary);
        if (in) {
            std::array<uint8_t, kSize> buf{};
            in.read(reinterpret_cast<char*>(buf.data()), kSize);
            if (in.gcount() == (std::streamsize)kSize) {
                std::copy(buf.begin(), buf.begin() + 32, kp.public_.begin());
                std::copy(buf.begin() + 32, buf.begin() + 96, kp.secret.begin());
                return kp;
            }
        }
    }
    kp = crypto::generateKeyPair();
    std::error_code ec;
    fs::create_directories(configDir(), ec);
    std::ofstream out(identityPath(), std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(kp.public_.data()), 32);
    out.write(reinterpret_cast<const char*>(kp.secret.data()), 64);
    out.flush();
    chmod(identityPath().c_str(), 0600);
    return kp;
}

std::pair<crypto::KeyPair, bool> loadIdentityIfExists() {
    std::ifstream in(identityPath(), std::ios::binary);
    crypto::KeyPair kp;
    if (in) {
        // 32-byte public key + 64-byte secret key.
        std::array<uint8_t, 96> buf{};
        in.read(reinterpret_cast<char*>(buf.data()), 96);
        if (in.gcount() == 96) {
            std::copy(buf.begin(), buf.begin() + 32, kp.public_.begin());
            std::copy(buf.begin() + 32, buf.begin() + 96, kp.secret.begin());
            return {kp, true};
        }
    }
    return {kp, false};
}

std::string identityPublicKeyHex() {
    crypto::KeyPair kp = loadOrCreateIdentity();
    return util::toHex(kp.public_);
}

static std::string configFileFor(const std::string& folder) {
    return folder + "/.peersync/config.json";
}

bool loadFolderConfig(const std::string& folder, FolderConfig& out) {
    out.folder = folder;
    std::ifstream in(configFileFor(folder));
    if (!in) return false;
    bool have_group = false;
    std::string line;
    while (std::getline(in, line)) {
        std::string key, value;
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        key = line.substr(0, colon);
        value = line.substr(colon + 1);
        while (!key.empty() && (key.front() == ' ' || key.front() == '"' ||
               key.front() == '\t')) key.erase(0, 1);
        while (!key.empty() && (key.back() == ' ' || key.back() == '"')) key.pop_back();
        while (!value.empty() && (value.front() == ' ' || value.front() == '"' || value.front() == '\t')) value.erase(0, 1);
        while (!value.empty() && (value.back() == ' ' || value.back() == '"')) value.pop_back();
        if (key == "group_id") {
            out.group_id = value;
            have_group = true;
        }
    }
    return true;  // folder is initialised even before a group is assigned
}

bool saveFolderConfig(const FolderConfig& cfg) {
    std::error_code ec;
    fs::create_directories(cfg.folder + "/.peersync", ec);
    if (ec) return false;
    std::ofstream out(configFileFor(cfg.folder), std::ios::trunc);
    if (!out) return false;
    out << "{\n  \"folder\": \"" << cfg.folder << "\",\n  \"group_id\": \"" << cfg.group_id
        << "\"\n}\n";
    out.flush();
    return true;
}

}  // namespace app