#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "util/buffer.h"

namespace protocol {

constexpr uint32_t PROTOCOL_VERSION = 1;

constexpr size_t MAX_FRAME_SIZE = 4 * 1024 * 1024;
constexpr size_t TRANSFER_CHUNK = 64 * 1024;

enum class MsgType : uint32_t {
    HELLO = 1,
    FILE_LIST = 2,
    FILE_REQUEST = 3,
    FILE_DATA = 4,
    DELETE = 5,
    RENAME = 6,
    KEEPALIVE = 7,
    ERROR = 8,
};

enum class ErrorCode : uint32_t {
    PROTOCOL_ERROR = 1,
    UNSUPPORTED = 2,
    VERIFY_FAILED = 3,
    MISBEHAVING_PEER = 4,
    BUSY = 5,
};

std::string msgTypeName(MsgType t);

struct HelloMsg {
    uint16_t version = PROTOCOL_VERSION;
    uint8_t capabilities = 0;
    uint64_t timestamp = 0;  // seconds since epoch
    std::array<uint8_t, 32> identity_pub{};
    std::array<uint8_t, 32> eph_pub{};
    std::array<uint8_t, 64> signature{};  // over version..eph_pub
};

// Bytes covered by the Ed25519 signature in HELLO, in order.
std::vector<uint8_t> helloSignedBytes(const HelloMsg& m);

struct FileEntry {
    bool is_dir = false;
    bool deleted = false;
    std::string path;
    uint64_t size = 0;
    uint64_t mtime = 0;
    std::array<uint8_t, 32> hash{};
};

struct FileListMsg {
    uint32_t total_count = 0;  // total entries across all frames
    std::vector<FileEntry> entries;  // may be a partial batch
};

struct FileRequestMsg {
    uint32_t seq = 0;
    std::string path;
    uint64_t offset = 0;
    uint64_t length = 0;  // 0 = rest of file
};

struct FileDataMsg {
    uint32_t seq = 0;
    std::string path;
    uint64_t offset = 0;
    uint32_t chunk_len = 0;
    bool last_chunk = false;
    std::vector<uint8_t> data;
};

struct DeleteMsg {
    std::string path;
};

struct RenameMsg {
    std::string from_path;
    std::string to_path;
    std::array<uint8_t, 32> hash{};
    uint64_t size = 0;
    uint64_t mtime = 0;
};

struct ErrorMsg {
    ErrorCode code = ErrorCode::PROTOCOL_ERROR;
    std::string message;
};

// ---------------------------------------------------------------------------
// Encoding / decoding of each logical message. These are pure functions over
// byte buffers and never touch sockets, so they can be unit tested.
// ---------------------------------------------------------------------------

std::vector<uint8_t> encodeHello(const HelloMsg& m);
std::optional<HelloMsg> decodeHello(const uint8_t* data, size_t size);

std::vector<uint8_t> encodeFileList(const FileListMsg& m);
std::optional<FileListMsg> decodeFileList(const uint8_t* data, size_t size);

std::vector<uint8_t> encodeFileRequest(const FileRequestMsg& m);
std::optional<FileRequestMsg> decodeFileRequest(const uint8_t* data, size_t size);

std::vector<uint8_t> encodeFileData(const FileDataMsg& m);
std::optional<FileDataMsg> decodeFileData(const uint8_t* data, size_t size);

std::vector<uint8_t> encodeDelete(const DeleteMsg& m);
std::optional<DeleteMsg> decodeDelete(const uint8_t* data, size_t size);

std::vector<uint8_t> encodeRename(const RenameMsg& m);
std::optional<RenameMsg> decodeRename(const uint8_t* data, size_t size);

std::vector<uint8_t> encodeKeepalive();
std::vector<uint8_t> encodeError(const ErrorMsg& m);
std::optional<ErrorMsg> decodeError(const uint8_t* data, size_t size);

// ---------------------------------------------------------------------------
// Frame I/O. A frame is: 4-byte type, 4-byte length, payload.
// ---------------------------------------------------------------------------

// Returns the size of the ciphertext for a secretstream push of plaintext_len.
// (1 tag byte per block, blocks are 16 bytes for XChaCha20-Poly1305.)
size_t encryptedLen(size_t plaintext_len);

}  // namespace protocol