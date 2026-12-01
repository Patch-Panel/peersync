#include "sha256.h"

#include <cerrno>
#include <cstdio>
#include <fstream>

namespace util {

HashResult hashFile(const std::string& path, size_t chunk_bytes) {
    HashResult result;
    std::ifstream file(path, std::ios::binary);
    if (!file) return result;

    Sha256 h;
    std::vector<char> buf(chunk_bytes);
    uint64_t total = 0;
    while (file) {
        file.read(buf.data(), static_cast<std::streamsize>(chunk_bytes));
        std::streamsize got = file.gcount();
        if (got > 0) {
            h.update(reinterpret_cast<const uint8_t*>(buf.data()),
                static_cast<size_t>(got));
            total += static_cast<uint64_t>(got);
        }
    }
    if (file.bad()) return result;
    result.digest = h.finish();
    result.size = total;
    result.ok = true;
    return result;
}

}  // namespace util