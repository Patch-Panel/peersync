#include "watcher.h"

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <functional>
#include <iostream>
#include <unordered_map>

#include <poll.h>
#include <sys/inotify.h>
#include <unistd.h>

namespace watcher {

namespace fs = std::filesystem;

Watcher::Watcher(std::string root, Callback callback, int debounce_ms)
    : root_(std::move(root)), callback_(std::move(callback)), debounce_ms_(debounce_ms) {}

Watcher::~Watcher() { stop(); }

bool Watcher::start() {
    if (running_) return true;
    if (root_.empty()) return false;

    ifd_ = inotify_init();
    if (ifd_ == -1) {
        std::perror("inotify_init");
        return false;
    }

    running_ = true;
    thread_ = std::thread(&Watcher::run, this);
    return true;
}

void Watcher::stop() {
    if (!running_) return;
    running_ = false;
    if (ifd_ >= 0) {
        int fd = ifd_;
        ifd_ = -1;
        close(fd);
    }
    if (thread_.joinable()) thread_.join();
}

void Watcher::run() {
    std::unordered_map<int, std::string> wd_to_path;
    addWatchRecursive(root_, wd_to_path);

    std::vector<char> buf(64 * 1024);
    std::set<std::string> pending;

    auto flush = [&] {
        if (!pending.empty()) {
            callback_(pending);
            pending.clear();
        }
    };

    while (running_) {
        pollfd pfd{};
        pfd.fd = ifd_;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int pr = poll(&pfd, 1, debounce_ms_);

        if (pr > 0 && (pfd.revents & POLLIN)) {
            ssize_t n = read(ifd_, buf.data(), buf.size());
            if (n == -1) {
                if (errno == EINTR) {
                    flush();
                    continue;
                }
                break;
            }
            if (n == 0) break;

            size_t pos = 0;
            while (pos + sizeof(inotify_event) <= static_cast<size_t>(n)) {
                auto* ev = reinterpret_cast<inotify_event*>(buf.data() + pos);
                pos += sizeof(inotify_event) + (ev->len > 0 ? ev->len : 0);

                if (ev->mask & IN_Q_OVERFLOW) {
                    overflowed_ = true;
                    continue;
                }

                std::string full = pathFor(ev->wd, ev->name, wd_to_path);

                if (ev->mask & IN_CREATE) {
                    if (ev->mask & IN_ISDIR) {
                        addWatchRecursive(full, wd_to_path);
                        pending.insert(full);
                    } else {
                        pending.insert(full);
                    }
                } else if (ev->mask & IN_DELETE) {
                    pending.insert(full);
                } else if (ev->mask & IN_MODIFY || ev->mask & IN_CLOSE_WRITE) {
                    if (!(ev->mask & IN_ISDIR)) pending.insert(full);
                } else if (ev->mask & IN_MOVED_FROM || ev->mask & IN_MOVED_TO) {
                    pending.insert(full);
                } else if (ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF)) {
                    if (ev->mask & IN_ISDIR) removeWatchRecursive(full, wd_to_path);
                    pending.insert(full);
                } else if (ev->mask & IN_ATTRIB) {
                    pending.insert(full);
                }
            }
        }

        flush();
    }
}

std::string Watcher::pathFor(int wd, const char* name,
    const std::unordered_map<int, std::string>& wd_to_path) const {
    auto it = wd_to_path.find(wd);
    if (it == wd_to_path.end()) return name ? name : "";
    return it->second + "/" + (name ? name : "");
}

int Watcher::addWatch(const std::string& dir,
    std::unordered_map<int, std::string>& wd_to_path) {
    int wd = inotify_add_watch(ifd_, dir.c_str(), kWatchedMask);
    if (wd == -1) {
        if (errno != ENOENT) std::perror(("inotify_add_watch " + dir).c_str());
        return -1;
    }
    wd_to_path[wd] = dir;
    return wd;
}

static bool isIngressDir(const fs::path& dir) {
    const std::string name = dir.filename().string();
    return name == ".peersync" || name.rfind(".sync-conflict-", 0) == 0;
}

void Watcher::addWatchRecursive(const std::string& dir,
    std::unordered_map<int, std::string>& wd_to_path) {
    std::error_code ec;
    if (!fs::is_directory(dir, ec)) return;
    if (isIngressDir(fs::path(dir))) return;
    int wd = addWatch(dir, wd_to_path);
    if (wd == -1) return;
    for (const auto& entry : fs::directory_iterator(dir, ec)) {
        if (entry.is_directory(ec)) {
            addWatchRecursive(entry.path().string(), wd_to_path);
        }
    }
}

void Watcher::removeWatchRecursive(const std::string& dir,
    std::unordered_map<int, std::string>& wd_to_path) {
    std::error_code ec;
    if (!fs::is_directory(dir, ec)) return;
    for (auto it = wd_to_path.begin(); it != wd_to_path.end();) {
        if (it->second == dir || it->second.rfind(dir + "/", 0) == 0) {
            inotify_rm_watch(ifd_, it->first);
            it = wd_to_path.erase(it);
        } else {
            ++it;
        }
    }
}

}  // namespace watcher