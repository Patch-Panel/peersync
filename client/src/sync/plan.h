#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

#include "protocol/message.h"
#include "store/db.h"

namespace p2p {

// The outcome of comparing our database with the other peer's manifest. This is
// a pure function over both states so it can be unit tested.
struct Plan {
    // The remote deleted a file we still have: delete locally (tombstone).
    std::vector<std::string> apply_delete;
    // We deleted a file the remote still has: send DELETE to the remote.
    std::vector<std::string> send_delete;
    // Paths where we need the remote's version (missing, changed, or we are the
    // conflict loser): send FILE_REQUEST.
    std::vector<std::string> want_download;
    // Paths where we are the conflict loser: rename our local version to the
    // conflict-copy name locally, then want_download covers the winner's.
    std::vector<std::string> conflict_rename;
};

// Build a reconciliation plan by comparing our database rows against the other
// peer's manifest. peer_id_self is our own identity fingerprint; peer_id_peer is
// the remote's. Deterministic so both sides compute the same decisions.
Plan computePlan(const std::unordered_map<std::string, store::FileRow>& ours,
    const std::unordered_map<std::string, protocol::FileEntry>& theirs,
    const std::string& peer_id_self, const std::string& peer_id_peer);

// Builds the conflict-copy path for a lost version: 
// <dir>/.sync-conflict-<peer>/<name>-<peer>-<mtime><ext>
std::string conflictCopyName(const std::string& path, const std::string& peer_id,
    uint64_t mtime);

}  // namespace p2p