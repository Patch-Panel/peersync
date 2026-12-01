// Unit tests for SHA-256 (util::Sha256) and known-answer hex checks.
#include <cstdio>
#include <string>

#include "test_common.h"
#include "util/sha256.h"

namespace {

const std::array<uint8_t, 32>& sha256Empty() {
    static const std::array<uint8_t, 32> h = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
    };
    return h;
}

const std::array<uint8_t, 32>& sha256Abc() {
    static const std::array<uint8_t, 32> h = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xb6, 0x1c, 0x8a, 0x8a, 0x97,
        0xf1, 0x5b, 0x59, 0x83, 0x33, 0xd7, 0xce, 0x5b,
    };
    return h;
}

bool fileExists(const std::string& path) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    std::fclose(f);
    return true;
}

void test_sha256_knownAnswers() {
    CHECK_EQ(util::Sha256::ofString(""), sha256Empty());
    CHECK_EQ(util::Sha256::ofString("abc"), sha256Abc());
}

void test_sha256_incremental() {
    // Feed byte-by-byte and in two parts; must match one-shot.
    const std::string s = "the quick brown fox jumps over the lazy dog";
    const auto whole = util::Sha256::ofString(s);

    util::Sha256 h;
    for (char c : s) h.update(std::string(1, c));
    CHECK_EQ(h.finish(), whole);

    util::Sha256 h2;
    h2.update(s.substr(0, 10));
    h2.update(s.substr(10));
    CHECK_EQ(h2.finish(), whole);
}

void test_hashFileRoundTrip() {
    const std::string path = "/tmp/peersync_test_hash.bin";
    const std::string content(1024 * 1024 + 3, 'x');
    {
        FILE* f = std::fopen(path.c_str(), "wb");
        std::fwrite(content.data(), 1, content.size(), f);
        std::fclose(f);
    }
    const auto hr = util::hashFile(path);
    CHECK_TRUE(hr.ok);
    CHECK_EQ(hr.size, content.size());
    CHECK_EQ(hr.digest, util::Sha256::ofString(content));
    CHECK_TRUE(fileExists(path));
    std::remove(path.c_str());
}

}  // namespace

int main() {
    std::puts("[test_sha256]");
    std::puts("SHA-256 known-answer and file hashing");
    RUN_TEST(test_sha256_knownAnswers);
    RUN_TEST(test_sha256_incremental);
    RUN_TEST(test_hashFileRoundTrip);
    TEST_SUMMARY();
    return tst::failureCount() == 0 ? 0 : 1;
}