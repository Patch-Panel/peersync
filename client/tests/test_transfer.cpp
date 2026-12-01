// Unit tests for transfer.h: safe temp-file mechanics, hash verification on
// finalize, and resume offsets. Runs against a temp directory.
#include <cstdio>
#include <filesystem>
#include <string>
#include <vector>

#include "test_common.h"
#include "transfer/transfer.h"
#include "util/sha256.h"
#include "util/buffer.h"

namespace {

std::string base() { return "/tmp/peersync_test_transfer_" + std::to_string(::getpid()); }

bool writeFile(const std::string& path, const std::vector<uint8_t>& data) {
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(path).parent_path(), ec);
    FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) return false;
    const size_t w = std::fwrite(data.data(), 1, data.size(), f);
    std::fclose(f);
    return w == data.size();
}

std::vector<uint8_t> readFile(const std::string& path) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return {};
    std::fseek(f, 0, SEEK_END);
    const long sz = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    std::vector<uint8_t> out(static_cast<size_t>(sz));
    const size_t n = sz > 0 ? std::fread(out.data(), 1, out.size(), f) : 0;
    std::fclose(f);
    out.resize(n);
    return out;
}

std::array<uint8_t, 32> hashOf(const std::vector<uint8_t>& v) {
    return util::Sha256::ofString(std::string(v.begin(), v.end()));
}

void test_incoming_dir_excluded_from_manifest_paths() {
    std::filesystem::remove_all(base());
    const std::string inc = transfer::incomingDir(base());
    CHECK_EQ(inc, base() + "/.peersync/.io");
    CHECK_FALSE(std::filesystem::exists(inc));
}

void test_prepare_append_finalize() {
    std::filesystem::remove_all(base());
    const std::string folder = base();
    const std::string rel = "docs/a.txt";
    const std::vector<uint8_t> content(200000, 'q');  // larger than nothing

    const auto expected = hashOf(content);
    CHECK_TRUE(transfer::prepareIncoming(folder, rel, 0, content.size()));

    // Append in chunks at absolute offsets, out of order chunks not allowed.
    const std::string tmp = transfer::tempPath(folder, rel);
    CHECK_TRUE(transfer::appendChunk(tmp, 0, content.data(), 65536));
    CHECK_TRUE(transfer::appendChunk(tmp, 65536, content.data() + 65536, 65536));
    const uint64_t rest = content.size() - 2 * 65536;
    CHECK_TRUE(transfer::appendChunk(tmp, 2 * 65536, content.data() + 2 * 65536, rest));

    CHECK_TRUE(transfer::finalizeIncoming(folder, rel, expected));
    CHECK_TRUE(std::filesystem::exists(folder + "/" + rel));
    CHECK_EQ(readFile(folder + "/" + rel), content);
    CHECK_FALSE(std::filesystem::exists(tmp));

    std::filesystem::remove_all(base());
}

void test_finalize_rejects_wrong_hash() {
    std::filesystem::remove_all(base());
    const std::string folder = base();
    const std::string rel = "bad.bin";
    const std::vector<uint8_t> good(100, 'x');
    const std::vector<uint8_t> evil = good;
    const auto evilHash = hashOf(good);
    const auto wrong = evilHash;
    wrong[0] ^= 0xFF;

    CHECK_TRUE(transfer::prepareIncoming(folder, rel, 0, good.size()));
    CHECK_TRUE(transfer::appendChunk(transfer::tempPath(folder, rel), 0, good.data(), good.size()));

    // Correct hash -> finalized.
    CHECK_TRUE(transfer::finalizeIncoming(folder, rel, evilHash));
    std::filesystem::remove_all(folder + "/" + rel);

    // Wrong hash -> rejected, temp removed, target absent.
    CHECK_TRUE(transfer::prepareIncoming(folder, rel, 0, good.size()));
    CHECK_TRUE(transfer::appendChunk(transfer::tempPath(folder, rel), 0, good.data(), good.size()));
    CHECK_FALSE(transfer::finalizeIncoming(folder, rel, wrong));
    CHECK_FALSE(std::filesystem::exists(folder + "/" + rel));
    std::filesystem::remove_all(base());
}

void test_resume_offset() {
    std::filesystem::remove_all(base());
    const std::string folder = base();
    const std::string rel = "resume.bin";
    const std::vector<uint8_t> content(200000, 'z');
    const auto expected = hashOf(content);

    // First attempt writes a prefix then fails (temp left on disk).
    CHECK_TRUE(transfer::prepareIncoming(folder, rel, 0, 200000));
    const std::string tmp = transfer::tempPath(folder, rel);
    CHECK_TRUE(transfer::appendChunk(tmp, 0, content.data(), 50000));

    // Resume with offset matching existing temp.
    CHECK_TRUE(transfer::prepareIncoming(folder, rel, 50000, 200000));
    CHECK_TRUE(transfer::appendChunk(tmp, 50000, content.data() + 50000,
        content.size() - 50000));
    CHECK_TRUE(transfer::finalizeIncoming(folder, rel, expected));
    CHECK_EQ(readFile(folder + "/" + rel), content);
    std::filesystem::remove_all(base());
}

void test_resume_mismatch_rejected() {
    std::filesystem::remove_all(base());
    const std::string folder = base();
    const std::string rel = "mismatch.bin";
    const std::vector<uint8_t> content(10, 'm');
    CHECK_TRUE(transfer::prepareIncoming(folder, rel, 0, 10));
    CHECK_TRUE(transfer::appendChunk(transfer::tempPath(folder, rel), 0, content.data(), 3));

    // Actual on-disk temp is 3 bytes, but caller claims 9 -> mismatch.
    CHECK_FALSE(transfer::prepareIncoming(folder, rel, 9, 10));
    transfer::discardTemp(folder, rel);
    std::filesystem::remove_all(base());
}

void test_read_chunk() {
    std::filesystem::remove_all(base());
    const std::string src = base() + "/src.bin";
    const std::vector<uint8_t> data(100, 'r');
    CHECK_TRUE(writeFile(src, data));
    uint8_t buf[64];
    size_t got = 0;
    CHECK_TRUE(transfer::readChunk(src, 0, buf, 64, got));
    CHECK_EQ(got, 64);
    CHECK_EQ(buf[0], 'r');
    CHECK_TRUE(transfer::readChunk(src, 96, buf, 64, got));
    CHECK_EQ(got, 4);  // tail
    std::filesystem::remove_all(base());
}

}  // namespace

int main() {
    std::puts("[test_transfer]");
    RUN_TEST(test_incoming_dir_excluded_from_manifest_paths);
    RUN_TEST(test_prepare_append_finalize);
    RUN_TEST(test_finalize_rejects_wrong_hash);
    RUN_TEST(test_resume_offset);
    RUN_TEST(test_resume_mismatch_rejected);
    RUN_TEST(test_read_chunk);
    TEST_SUMMARY();
    return tst::failureCount() == 0 ? 0 : 1;
}