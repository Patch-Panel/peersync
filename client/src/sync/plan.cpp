#include "plan.h"

#include <algorithm>

#include "util/buffer.h"

namespace p2p {

namespace {

constexpr std::array<uint8_t, 32> kZeroHash{};

// True when a side has changed since the last agreed (base) version.
bool changedSinceBase(const std::array<uint8_t, 32>& current,
    const std::array<uint8_t, 32>& base) {
    return current != base;
}

// Deterministic loser selection for conflicts: the peer with the higher
// (mtime, peer_id) ordering wins the original path; the other side renames its
// version to a conflict copy. Both peers compute this identically, so the
// outcomes always agree.
bool peerWins(const protocol::FileEntry& theirs, const store::FileRow& ours,
    const std::string& peer_id_self, const std::string& peer_id_peer) {
    if (theirs.mtime != ours.mtime) return theirs.mtime > ours.mtime;
    return peer_id_peer > peer_id_self;
}

}  // namespace

Plan computePlan(const std::unordered_map<std::string, store::FileRow>& ours,
    const std::unordered_map<std::string, protocol::FileEntry>& theirs,
    const std::string& peer_id_self, const std::string& peer_id_peer) {
    Plan plan;
    std::unordered_map<std::string, bool> handled;

    for (const auto& [path, row] : ours) {
        auto it = theirs.find(path);
        if (it == theirs.end()) {
            // Only we have it. If we already deleted it, nothing to do; a file
            // the remote never had cannot be "undeleted" there.
            handled[path] = true;
            if (row.deleted) continue;
            // The remote lacks this path entirely and will request it.
            continue;
        }
        handled[path] = true;
        const protocol::FileEntry& entry = it->second;

        if (row.deleted && entry.deleted) continue;  // both deleted
        if (row.deleted) {
            plan.send_delete.push_back(path);  // we deleted, remote still has it
            continue;
        }
        if (entry.deleted) {
            plan.apply_delete.push_back(path);  // remote deleted, we still have it
            continue;
        }
        if (row.hash == entry.hash) continue;  // identical content

        // Content differs. Decide authorship via base hashes.
        const bool self_changed = changedSinceBase(row.hash, row.base_hash);
        // The remote's base should equal our base after a clean sync; if the
        // remote's current hash differs from our base, the remote changed too.
        const bool peer_changed = changedSinceBase(entry.hash, row.base_hash);

        if (self_changed && peer_changed) {
            // Conflict: both changed since the last agreed version. Keep both.
            if (peerWins(entry, row, peer_id_self, peer_id_peer)) {
                // We are the loser: rename our version to a conflict copy, then
                // download the winner's version.
                plan.conflict_rename.push_back(path);
                plan.want_download.push_back(path);
            }
            // We are the winner: keep the path; the remote downloads ours
            // (nothing to schedule here; we answer FILE_REQUEST).
            continue;
        }
        if (peer_changed) {
            // Only the remote changed: we are behind, download their version.
            plan.want_download.push_back(path);
            continue;
        }
        // Only we changed (or neither changed, which cannot happen when the
        // hashes differ): the remote is behind and will request our version.
    }

    // Paths only the remote has: download them (directories are created
    // implicitly by their children being transferred and never requested).
    for (const auto& [path, entry] : theirs) {
        if (!handled.count(path) && !entry.deleted && !entry.is_dir) {
            plan.want_download.push_back(path);
        }
    }

    return plan;
}

std::string conflictCopyName(const std::string& path, const std::string& peer_id,
    uint64_t mtime) {
    // <dir>/.sync-conflict-<peer>/<name>-<peer>-<mtime><ext>
    auto dot = path.find_last_of('/');
    const std::string parent = (dot == std::string::npos) ? "" : path.substr(0, dot + 1);
    const std::string leaf = (dot == std::string::npos) ? path : path.substr(dot + 1);
    const auto ext = leaf.find_last_of('.');
    const std::string stem = (ext == std::string::npos) ? leaf : leaf.substr(0, ext);
    const std::string suffix = (ext == std::string::npos) ? "" : leaf.substr(ext);
    return parent + ".sync-conflict-" + peer_id + "/" + stem + "-" + peer_id + "-" +
           std::to_string(mtime) + suffix;
}

}  // namespace p2p