#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace transfer {

// Low-level, state-free file transfer helpers. The sync engine owns policy
// (what to request, when to finalize); this module owns safe on-disk
// mechanics.

struct FileInfo {
    uint64_t size = 0;
    uint64_t mtime = 0;  // seconds since epoch
    std::array<uint8_t, 32> hash{};
    bool ok = false;
};

// Hash + stat a regular file (streaming, so large files use little memory).
FileInfo statInfo(const std::string& path);

// The directory holding in-flight (not yet verified) files. Deliberately
// unseen by the watcher and excluded from the DB so it never syncs itself.
std::string incomingDir(const std::string& folder);

// Path of the temp file used for a given relative sync-root path. Stable across
// restarts so interrupted transfers can resume.
std::string tempPath(const std::string& folder, const std::string& relpath);

// Open/create the temp file for an incoming transfer. If resume_offset == 0
// any previous temp is truncated; otherwise prior bytes are kept for resume.
// Returns false on error.
bool prepareIncoming(const std::string& folder, const std::string& relpath,
    uint64_t resume_offset, uint64_t total_size);

// Append one chunk at an absolute file offset.
bool appendChunk(const std::string& tmp, uint64_t offset, const uint8_t* data,
    size_t len);

// Read a chunk from a source file at an offset.
bool readChunk(const std::string& src, uint64_t offset, uint8_t* buf,
    size_t len, size_t& got);

// Called only after the last chunk: verifies SHA-256 against expected and, on
// match, atomically moves the temp file into place under folder/relpath.
// On success the caller must record the file in the DB.
bool finalizeIncoming(const std::string& folder, const std::string& relpath,
    const std::array<uint8_t, 32>& expected_hash);

// Discard an incomplete temp file.
void discardTemp(const std::string& folder, const std::string& relpath);

// Ensure parent directories for folder/relpath exist.
bool ensureParentDirs(const std::string& folder, const std::string& relpath);

// Atomically move src to dst and fsync dst's parent directory.
bool atomicMove(const std::string& src, const std::string& dst);

}  // namespace transfer