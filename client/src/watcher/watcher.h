#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>

#include <sys/inotify.h>

// Recursive Linux inotify watcher. Emits debounced batches of changed paths to
// the callback. Handles new subdirectories, deletes, renames and overflow.
namespace watcher {

class Watcher {
public:
    using Callback = std::function<void(const std::set<std::string>& paths)>;

    // root: absolute path of the sync folder. callback: invoked (from this
    // object's own thread) roughly every debounce_ms with the set of paths
    // that changed in that window.
    Watcher(std::string root, Callback callback, int debounce_ms = 250);

    ~Watcher();

    Watcher(const Watcher&) = delete;
    Watcher& operator=(const Watcher&) = delete;

    bool start();
    void stop();
    bool running() const { return running_; }
    bool overflowed() const { return overflowed_; }
    void clearOverflow() { overflowed_ = false; }

private:
    static constexpr uint32_t kWatchedMask =
        IN_CREATE | IN_DELETE | IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_FROM |
        IN_MOVED_TO | IN_DELETE_SELF | IN_MOVE_SELF | IN_ATTRIB;

    void run();
    std::string pathFor(int wd, const char* name,
        const std::unordered_map<int, std::string>& wd_to_path) const;
    int addWatch(const std::string& dir,
        std::unordered_map<int, std::string>& wd_to_path);
    void addWatchRecursive(const std::string& dir,
        std::unordered_map<int, std::string>& wd_to_path);
    void removeWatchRecursive(const std::string& dir,
        std::unordered_map<int, std::string>& wd_to_path);

    std::string root_;
    Callback callback_;
    int debounce_ms_;
    int ifd_ = -1;
    std::thread thread_;
    std::atomic<bool> running_{false};
    std::atomic<bool> overflowed_{false};
};

}  // namespace watcher