#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <sqlite3.h>

namespace store {

enum class SyncState : int { PENDING = 0, SYNCED = 1, NEEDS_UPDATE = 2 };

const char* syncStateName(SyncState s);
SyncState parseSyncState(const std::string& name);

struct FileRow {
    std::string path;
    std::array<uint8_t, 32> hash{};
    uint64_t size = 0;
    uint64_t mtime = 0;
    SyncState sync_state = SyncState::PENDING;
    std::array<uint8_t, 32> base_hash{};
    bool deleted = false;
    bool is_dir = false;
};

// Thin RAII wrapper over a SQLite database file. One connection per process;
// writes are wrapped in explicit transactions by the caller.
class Store {
public:
    explicit Store(const std::string& path);
    ~Store();
    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;

    bool open();
    void close();

    // All-or-nothing write group.
    class Transaction {
    public:
        explicit Transaction(Store& s);
        ~Transaction();
        Transaction(const Transaction&) = delete;
        Transaction& operator=(const Transaction&) = delete;
        bool commit();

    private:
        Store& store_;
        bool finished_ = false;
    };

    bool upsertFile(const FileRow& row);
    std::optional<FileRow> getFile(const std::string& path);
    bool hasFile(const std::string& path);
    std::vector<FileRow> allFiles() const;
    bool deleteRow(const std::string& path);
    bool markDeleted(const std::string& path);

    void setSyncState(const std::string& path, SyncState state);
    void setBaseHash(const std::string& path, const std::array<uint8_t, 32>& hash);

    void putMeta(const std::string& key, const std::string& value);
    std::optional<std::string> getMeta(const std::string& key);

    // Partial file-transfer resume state (path -> offset + expected hash).
    bool upsertPartial(const std::string& path, uint64_t offset,
        const std::array<uint8_t, 32>& hash);
    std::optional<std::pair<uint64_t, std::array<uint8_t, 32>>> getPartial(
        const std::string& path);
    bool deletePartial(const std::string& path);

    bool exec(const std::string& sql);

private:
    std::string path_;
    sqlite3* db_ = nullptr;
    bool open_ = false;
};

}  // namespace store