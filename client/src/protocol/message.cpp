#include "message.h"

#include <cstring>
#include <stdexcept>

namespace protocol {

std::string msgTypeName(MsgType t) {
    switch (t) {
        case MsgType::HELLO:
            return "HELLO";
        case MsgType::FILE_LIST:
            return "FILE_LIST";
        case MsgType::FILE_REQUEST:
            return "FILE_REQUEST";
        case MsgType::FILE_DATA:
            return "FILE_DATA";
        case MsgType::DELETE:
            return "DELETE";
        case MsgType::RENAME:
            return "RENAME";
        case MsgType::KEEPALIVE:
            return "KEEPALIVE";
        case MsgType::ERROR:
            return "ERROR";
    }
    return "UNKNOWN";
}

using util::Reader;
using util::Writer;

static void encodeEntry(Writer& w, const FileEntry& e) {
    uint8_t flags = (e.is_dir ? 0x01 : 0x00) | (e.deleted ? 0x02 : 0x00);
    w.putU8(flags);
    w.putString(e.path);
    w.putU64(e.size);
    w.putU64(e.mtime);
    w.putHash(e.hash);
}

bool decodeEntry(Reader& r, FileEntry& e) {
    uint8_t flags;
    if (!r.getU8(flags)) return false;
    e.is_dir = (flags & 0x01) != 0;
    e.deleted = (flags & 0x02) != 0;
    if (!r.getString(e.path)) return false;
    if (!r.getU64(e.size)) return false;
    if (!r.getU64(e.mtime)) return false;
    if (!r.getHash(e.hash)) return false;
    return true;
}

std::vector<uint8_t> helloSignedBytes(const HelloMsg& m) {
    util::Writer w;
    w.putU16(m.version);
    w.putU8(m.capabilities);
    w.putU64(m.timestamp);
    w.putBytes(m.identity_pub.data(), m.identity_pub.size());
    w.putBytes(m.eph_pub.data(), m.eph_pub.size());
    return w.data();
}

std::vector<uint8_t> encodeHello(const HelloMsg& m) {
    util::Writer w;
    w.putU16(m.version);
    w.putU8(m.capabilities);
    w.putU64(m.timestamp);
    w.putBytes(m.identity_pub.data(), m.identity_pub.size());
    w.putBytes(m.eph_pub.data(), m.eph_pub.size());
    w.putBytes(m.signature.data(), m.signature.size());
    return w.data();
}

std::optional<HelloMsg> decodeHello(const uint8_t* data, size_t size) {
    util::Reader r(data, size);
    HelloMsg m;
    if (!r.getU16(m.version)) return std::nullopt;
    if (!r.getU8(m.capabilities)) return std::nullopt;
    if (!r.getU64(m.timestamp)) return std::nullopt;
    if (!r.getBytes(m.identity_pub.data(), 32)) return std::nullopt;
    if (!r.getBytes(m.eph_pub.data(), 32)) return std::nullopt;
    if (!r.getBytes(m.signature.data(), 64)) return std::nullopt;
    if (!r.atEnd()) return std::nullopt;
    return m;
}

// --- FILE_LIST -------------------------------------------------------------

std::vector<uint8_t> encodeFileList(const FileListMsg& m) {
    util::Writer w;
    w.putU32(m.total_count);
    w.putU32(static_cast<uint32_t>(m.entries.size()));
    for (const auto& e : m.entries) encodeEntry(w, e);
    return w.data();
}

std::optional<FileListMsg> decodeFileList(const uint8_t* data, size_t size) {
    util::Reader r(data, size);
    FileListMsg m;
    if (!r.getU32(m.total_count)) return std::nullopt;
    uint32_t batch;
    if (!r.getU32(batch)) return std::nullopt;
    if (batch > m.total_count) return std::nullopt;
    m.entries.reserve(batch);
    for (uint32_t i = 0; i < batch; ++i) {
        FileEntry e;
        if (!decodeEntry(r, e)) return std::nullopt;
        m.entries.push_back(std::move(e));
    }
    if (!r.atEnd()) return std::nullopt;
    return m;
}

// --- FILE_REQUEST ----------------------------------------------------------

std::vector<uint8_t> encodeFileRequest(const FileRequestMsg& m) {
    util::Writer w;
    w.putU32(m.seq);
    w.putString(m.path);
    w.putU64(m.offset);
    w.putU64(m.length);
    return w.data();
}

std::optional<FileRequestMsg> decodeFileRequest(const uint8_t* data, size_t size) {
    util::Reader r(data, size);
    FileRequestMsg m;
    if (!r.getU32(m.seq)) return std::nullopt;
    if (!r.getString(m.path)) return std::nullopt;
    if (!r.getU64(m.offset)) return std::nullopt;
    if (!r.getU64(m.length)) return std::nullopt;
    if (!r.atEnd()) return std::nullopt;
    if (m.path.empty() || m.path.size() > 0xFFFF) return std::nullopt;
    return m;
}

// --- FILE_DATA -------------------------------------------------------------

std::vector<uint8_t> encodeFileData(const FileDataMsg& m) {
    util::Writer w;
    w.putU32(m.seq);
    w.putString(m.path);
    w.putU64(m.offset);
    w.putU32(m.chunk_len);
    w.putU8(m.last_chunk ? 0x01 : 0x00);
    if (m.chunk_len > TRANSFER_CHUNK) throw std::runtime_error("chunk too large");
    w.putBytes(m.data.data(), m.data.size());
    return w.data();
}

std::optional<FileDataMsg> decodeFileData(const uint8_t* data, size_t size) {
    util::Reader r(data, size);
    FileDataMsg m;
    if (!r.getU32(m.seq)) return std::nullopt;
    if (!r.getString(m.path)) return std::nullopt;
    if (!r.getU64(m.offset)) return std::nullopt;
    if (!r.getU32(m.chunk_len)) return std::nullopt;
    uint8_t last;
    if (!r.getU8(last)) return std::nullopt;
    m.last_chunk = (last != 0);
    if (m.chunk_len > size_t(MAX_FRAME_SIZE)) return std::nullopt;
    m.data.resize(m.chunk_len);
    if (m.chunk_len > 0 && !r.getBytes(m.data.data(), m.chunk_len)) return std::nullopt;
    if (!r.atEnd()) return std::nullopt;
    return m;
}

// --- DELETE ----------------------------------------------------------------

std::vector<uint8_t> encodeDelete(const DeleteMsg& m) {
    util::Writer w;
    w.putString(m.path);
    return w.data();
}

std::optional<DeleteMsg> decodeDelete(const uint8_t* data, size_t size) {
    util::Reader r(data, size);
    DeleteMsg m;
    if (!r.getString(m.path)) return std::nullopt;
    if (m.path.empty()) return std::nullopt;
    if (!r.atEnd()) return std::nullopt;
    return m;
}

// --- RENAME ----------------------------------------------------------------

std::vector<uint8_t> encodeRename(const RenameMsg& m) {
    util::Writer w;
    w.putString(m.from_path);
    w.putString(m.to_path);
    w.putHash(m.hash);
    w.putU64(m.size);
    w.putU64(m.mtime);
    return w.data();
}

std::optional<RenameMsg> decodeRename(const uint8_t* data, size_t size) {
    util::Reader r(data, size);
    RenameMsg m;
    if (!r.getString(m.from_path)) return std::nullopt;
    if (!r.getString(m.to_path)) return std::nullopt;
    if (!r.getHash(m.hash)) return std::nullopt;
    if (!r.getU64(m.size)) return std::nullopt;
    if (!r.getU64(m.mtime)) return std::nullopt;
    if (m.from_path.empty() || m.to_path.empty()) return std::nullopt;
    if (!r.atEnd()) return std::nullopt;
    return m;
}

// --- KEEPALIVE / ERROR -----------------------------------------------------

std::vector<uint8_t> encodeKeepalive() { return {}; }

std::vector<uint8_t> encodeError(const ErrorMsg& m) {
    util::Writer w;
    w.putU32(static_cast<uint32_t>(m.code));
    w.putString(m.message);
    return w.data();
}

std::optional<ErrorMsg> decodeError(const uint8_t* data, size_t size) {
    util::Reader r(data, size);
    ErrorMsg m;
    uint32_t code;
    if (!r.getU32(code)) return std::nullopt;
    m.code = static_cast<ErrorCode>(code);
    if (!r.getString(m.message)) return std::nullopt;
    if (!r.atEnd()) return std::nullopt;
    return m;
}

// --- helpers ---------------------------------------------------------------

size_t encryptedLen(size_t plaintext_len) {
    // XChaCha20-Poly1305 secretstream adds exactly 17 bytes per message
    // (1 tag byte + 16-byte AEAD tag), with no block padding.
    return plaintext_len + 17;
}

}  // namespace protocol