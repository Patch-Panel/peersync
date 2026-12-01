// Unit tests for protocol message encode/decode (pure functions over byte
// buffers, no sockets involved) and frame frame length accounting.
#include <cstdio>
#include <vector>

#include "protocol/message.h"
#include "test_common.h"
#include "util/sha256.h"

namespace {

std::vector<uint8_t> region(const std::vector<uint8_t>& v) { return v; }

void test_hello_roundtrip() {
    protocol::HelloMsg m;
    m.version = protocol::PROTOCOL_VERSION;
    m.timestamp = 1234567890;
    for (int i = 0; i < 32; ++i) m.identity_pub[i] = static_cast<uint8_t>(i);
    for (int i = 0; i < 32; ++i) m.eph_pub[i] = static_cast<uint8_t>(i + 1 % 256);
    for (int i = 0; i < 64; ++i) m.signature[i] = static_cast<uint8_t>(i);

    const std::vector<uint8_t> enc = protocol::encodeHello(m);
    const auto dec = protocol::decodeHello(enc.data(), enc.size());
    CHECK_TRUE(dec.has_value());
    if (!dec) return;
    CHECK_EQ(dec->version, m.version);
    CHECK_EQ(dec->timestamp, m.timestamp);
    CHECK_EQ(dec->identity_pub, m.identity_pub);
    CHECK_EQ(dec->eph_pub, m.eph_pub);
    CHECK_EQ(dec->signature, m.signature);
    CHECK_TRUE(protocol::helloSignedBytes(*dec).size() > 0);
}

void test_fileList_roundtrip() {
    protocol::FileListMsg m;
    m.total_count = 3;
    protocol::FileEntry e;
    e.path = "a/b.txt";
    e.is_dir = false;
    e.size = 17;
    e.mtime = 999;
    e.hash = util::Sha256::ofString("hello");
    m.entries.push_back(e);
    e.path = "";  // empty-string path edge
    e.hash = util::Sha256::ofString("");
    m.entries.push_back(e);
    e.path = "dir/";
    e.is_dir = true;
    e.hash[0] ^= 0xFF;  // make hash differ
    m.entries.push_back(e);

    const std::vector<uint8_t> enc = protocol::encodeFileList(m);
    const auto dec = protocol::decodeFileList(enc.data(), enc.size());
    CHECK_TRUE(dec.has_value());
    if (!dec) return;
    CHECK_EQ(dec->total_count, m.total_count);
    CHECK_EQ(dec->entries.size(), m.entries.size());
    for (size_t i = 0; i < m.entries.size(); ++i) {
        CHECK_EQ(dec->entries[i].path, m.entries[i].path);
        CHECK_EQ(dec->entries[i].is_dir, m.entries[i].is_dir);
        CHECK_EQ(dec->entries[i].size, m.entries[i].size);
        CHECK_EQ(dec->entries[i].mtime, m.entries[i].mtime);
        CHECK_EQ(dec->entries[i].hash, m.entries[i].hash);
    }
}

void test_fileRequest_roundtrip() {
    protocol::FileRequestMsg m;
    m.seq = 42;
    m.path = "sub/file.bin";
    m.offset = 70000;
    m.length = 65536;

    const std::vector<uint8_t> enc = protocol::encodeFileRequest(m);
    const auto dec = protocol::decodeFileRequest(enc.data(), enc.size());
    CHECK_TRUE(dec.has_value());
    if (!dec) return;
    CHECK_EQ(dec->seq, m.seq);
    CHECK_EQ(dec->path, m.path);
    CHECK_EQ(dec->offset, m.offset);
    CHECK_EQ(dec->length, m.length);
}

void test_fileData_roundtrip() {
    protocol::FileDataMsg m;
    m.seq = 7;
    m.path = "big.dat";
    m.offset = 4096;
    m.chunk_len = 16;
    m.last_chunk = true;
    const std::vector<uint8_t> blob(16, 0xAB);
    m.data = blob;

    const std::vector<uint8_t> enc = protocol::encodeFileData(m);
    const auto dec = protocol::decodeFileData(enc.data(), enc.size());
    CHECK_TRUE(dec.has_value());
    if (!dec) return;
    CHECK_EQ(dec->seq, m.seq);
    CHECK_EQ(dec->path, m.path);
    CHECK_EQ(dec->offset, m.offset);
    CHECK_EQ(dec->chunk_len, m.chunk_len);
    CHECK_EQ(dec->last_chunk, m.last_chunk);
    CHECK_EQ(dec->data, m.data);
}

void test_delete_rename_roundtrip() {
    protocol::DeleteMsg dm;
    dm.path = "old/name.txt";
    const auto dell = protocol::decodeDelete(protocol::encodeDelete(dm).data(),
        protocol::encodeDelete(dm).size());
    CHECK_TRUE(dell.has_value());
    if (dell) CHECK_EQ(dell->path, dm.path);

    protocol::RenameMsg rm;
    rm.from_path = "a.txt";
    rm.to_path = "b.txt";
    rm.size = 5;
    rm.mtime = 1;
    rm.hash = util::Sha256::ofString("b.txt");
    const std::vector<uint8_t> rec = protocol::encodeRename(rm);
    const auto rdec = protocol::decodeRename(rec.data(), rec.size());
    CHECK_TRUE(rdec.has_value());
    if (!rdec) return;
    CHECK_EQ(rdec->from_path, rm.from_path);
    CHECK_EQ(rdec->to_path, rm.to_path);
    CHECK_EQ(rdec->size, rm.size);
    CHECK_EQ(rdec->mtime, rm.mtime);
    CHECK_EQ(rdec->hash, rm.hash);
}

void test_malformedInputsRejected() {
    // Empty payload should not decode.
    CHECK_FALSE(protocol::decodeHello(nullptr, 0).has_value());
    CHECK_FALSE(protocol::decodeFileList(nullptr, 0).has_value());
    CHECK_FALSE(protocol::decodeFileRequest(nullptr, 0).has_value());
    CHECK_FALSE(protocol::decodeError(nullptr, 0).has_value());

    // Truncated valid-looking blobs must be rejected, not crash.
    protocol::FileRequestMsg m;
    m.path = "definitely-truncated";
    const std::vector<uint8_t> enc = protocol::encodeFileRequest(m);
    for (size_t trunc = 1; trunc < enc.size(); trunc += 7) {
        CHECK_FALSE(protocol::decodeFileRequest(enc.data(), trunc).has_value());
    }
}

void test_errorMessage_roundtrip() {
    protocol::ErrorMsg m;
    m.code = protocol::ErrorCode::VERIFY_FAILED;
    m.message = "identity mismatch";
    const std::vector<uint8_t> enc = protocol::encodeError(m);
    const auto dec = protocol::decodeError(enc.data(), enc.size());
    CHECK_TRUE(dec.has_value());
    if (dec) CHECK_EQ(dec->message, m.message);
}

void test_frameSizeLimits() {
    // A payload much larger than MAX_FRAME_SIZE must still encode; the
    // protocol rejects oversized frames at the connection layer.
    CHECK_EQ(protocol::MAX_FRAME_SIZE > 1024 * 1024, true);
    protocol::FileDataMsg m;
    m.data.assign(protocol::MAX_FRAME_SIZE, 'x');
    m.chunk_len = static_cast<uint32_t>(m.data.size());
    const std::vector<uint8_t> enc = protocol::encodeFileData(m);
    CHECK_EQ(enc.size() > protocol::MAX_FRAME_SIZE, true);
}

}  // namespace

int main() {
    std::puts("[test_message]");
    RUN_TEST(test_hello_roundtrip);
    RUN_TEST(test_fileList_roundtrip);
    RUN_TEST(test_fileRequest_roundtrip);
    RUN_TEST(test_fileData_roundtrip);
    RUN_TEST(test_delete_rename_roundtrip);
    RUN_TEST(test_errorMessage_roundtrip);
    RUN_TEST(test_malformedInputsRejected);
    RUN_TEST(test_frameSizeLimits);
    TEST_SUMMARY();
    return tst::failureCount() == 0 ? 0 : 1;
}