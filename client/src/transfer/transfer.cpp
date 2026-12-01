#include "transfer.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <vector>

#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "util/sha256.h"

namespace transfer {

namespace fs = std::filesystem;

FileInfo statInfo(const std::string& path) {
    FileInfo info;
    std::error_code ec;
    auto st = fs::status(path, ec);
    if (ec || !fs::is_regular_file(st)) return info;
    const auto hr = util::hashFile(path);
    if (!hr.ok) return info;
    info.hash = hr.digest;
    info.size = hr.size;
    info.mtime = static_cast<uint64_t>(fs::last_write_time(path, ec).time_since_epoch().count());
    info.ok = true;
    return info;
}

std::string incomingDir(const std::string& folder) {
    return folder + "/.peersync/.io";
}

static std::string sanitize(const std::string& relpath) {
    std::string out;
    out.reserve(relpath.size());
    for (char c : relpath) {
        if (c == '/') out += '~';  // ~ cannot appear in a real path from us
        else out += c;
    }
    return out;
}

std::string tempPath(const std::string& folder, const std::string& relpath) {
    return incomingDir(folder) + "/" + sanitize(relpath) + ".part";
}

static std::string targetPath(const std::string& folder, const std::string& relpath) {
    return folder + "/" + relpath;
}

bool ensureParentDirs(const std::string& folder, const std::string& relpath) {
    std::error_code ec;
    fs::path p = targetPath(folder, relpath);
    if (fs::create_directories(p.parent_path(), ec)) {
        return !ec;
    }
    return !ec;
}

bool prepareIncoming(const std::string& folder, const std::string& relpath,
    uint64_t resume_offset, uint64_t total_size) {
    std::error_code ec;
    fs::create_directories(incomingDir(folder), ec);
    if (ec) return false;
    ensureParentDirs(folder, relpath);

    const std::string tmp = tempPath(folder, relpath);
    if (resume_offset == 0) {
        std::remove(tmp.c_str());
    }
    std::FILE* f = std::fopen(tmp.c_str(), "r+b");
    if (!f) {
        f = std::fopen(tmp.c_str(), "w+b");
        if (!f) return false;
    }
    if (std::fseek(f, 0, SEEK_END) != 0) {
        std::fclose(f);
        return false;
    }
    const long current = std::ftell(f);
    if (resume_offset > 0 && static_cast<uint64_t>(current) != resume_offset) {
        std::fclose(f);
        return false;  // cannot resume cleanly
    }
    if (total_size > 0 && resume_offset > total_size) {
        std::fclose(f);
        return false;
    }
    std::fclose(f);
    return true;
}

bool appendChunk(const std::string& tmp, uint64_t offset, const uint8_t* data,
    size_t len) {
    std::FILE* f = std::fopen(tmp.c_str(), "r+b");
    if (!f) return false;
    bool ok = std::fseek(f, static_cast<long>(offset), SEEK_SET) == 0;
    if (ok) ok = std::fwrite(data, 1, len, f) == len;
    if (ok && std::fflush(f) != 0) ok = false;
    std::fclose(f);
    return ok;
}

bool readChunk(const std::string& src, uint64_t offset, uint8_t* buf,
    size_t len, size_t& got) {
    std::FILE* f = std::fopen(src.c_str(), "rb");
    if (!f) return false;
    bool ok = std::fseek(f, static_cast<long>(offset), SEEK_SET) == 0;
    got = 0;
    if (ok) {
        got = std::fread(buf, 1, len, f);
        ok = !std::ferror(f);
    }
    std::fclose(f);
    return ok;
}

bool finalizeIncoming(const std::string& folder, const std::string& relpath,
    const std::array<uint8_t, 32>& expected_hash) {
    const std::string tmp = tempPath(folder, relpath);
    const auto hr = util::hashFile(tmp);
    if (!hr.ok || hr.digest != expected_hash) return false;

    std::FILE* f = std::fopen(tmp.c_str(), "rb");
    if (!f) return false;
    bool ok = std::fflush(f) == 0 && fsync(fileno(f)) == 0;
    std::fclose(f);
    if (!ok) return false;

    const std::string dst = targetPath(folder, relpath);
    if (!atomicMove(tmp, dst)) return false;
    return true;
}

void discardTemp(const std::string& folder, const std::string& relpath) {
    std::remove(tempPath(folder, relpath).c_str());
}

bool atomicMove(const std::string& src, const std::string& dst) {
    if (::rename(src.c_str(), dst.c_str()) != 0) return false;
    std::error_code ec;
    auto parent = fs::path(dst).parent_path();
    if (fs::exists(parent, ec)) {
        int dfd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY);
        if (dfd >= 0) {
            fsync(dfd);
            ::close(dfd);
        }
    }
    return true;
}

}  // namespace transfer