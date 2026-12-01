#pragma once

#include <array>
#include <cstdint>
#include <string>

#include "crypto/identity.h"

namespace app {

// Central place for all local configuration paths and the folder's own
// metadata. Private keys never live inside the shared folder.

std::string configDir();
std::string identityPath();
std::string peersPath();
std::string rendezvousHost();
std::string rendezvousPort();

// Loads the persistent identity for this machine. If the file does not exist,
// generates a new identity, writes it with 0600 permissions, and returns it.
crypto::KeyPair loadOrCreateIdentity();

// Missing identity means we have never run `init`; result.second says so.
std::pair<crypto::KeyPair, bool> loadIdentityIfExists();

std::string identityPublicKeyHex();

// Group/folder metadata lives in <folder>/.peersync/config.json.
struct FolderConfig {
    std::string folder;
    std::string group_id;
};

// Loads the folder config. Returns false if absent.
bool loadFolderConfig(const std::string& folder, FolderConfig& out);
// Writes the folder config. Returns false on error.
bool saveFolderConfig(const FolderConfig& cfg);

}  // namespace app