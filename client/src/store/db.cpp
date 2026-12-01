#include "db.h"

#include <cstring>

#include "util/buffer.h"

namespace store {

const char* syncStateName(SyncState s) {
    switch (s) {
        case SyncState::PENDING:
            return "PENDING";
        case SyncState::SYNCED:
            return "SYNCED";
        case SyncState::NEEDS_UPDATE:
            return "NEEDS_UPDATE";
    }
    return "PENDING";
}

SyncState parseSyncState(const std::string& name) {
    if (name == "SYNCED") return SyncState::SYNCED;
    if (name == "NEEDS_UPDATE") return SyncState::NEEDS_UPDATE;
    return SyncState::PENDING;
}

static const char* kSchema = R"sql(
CREATE TABLE IF NOT EXISTS files (
  path       TEXT PRIMARY KEY,
  hash       BLOB NOT NULL,
  size       INTEGER NOT NULL,
  mtime      INTEGER NOT NULL,
  sync_state TEXT NOT NULL DEFAULT 'PENDING',
  base_hash  BLOB NOT NULL,
  deleted    INTEGER NOT NULL DEFAULT 0,
  is_dir     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS partial (
  path       TEXT PRIMARY KEY,
  offset     INTEGER NOT NULL,
  hash       BLOB NOT NULL
);
)sql";

Store::Store(const std::string& path) : path_(path) { open(); }

Store::~Store() { close(); }

bool Store::open() {
    if (open_) return true;
    if (sqlite3_open(path_.c_str(), &db_) != SQLITE_OK) {
        if (db_) sqlite3_close(db_);
        db_ = nullptr;
        return false;
    }
    if (sqlite3_exec(db_, kSchema, nullptr, nullptr, nullptr) != SQLITE_OK) {
        close();
        return false;
    }
    sqlite3_busy_timeout(db_, 2000);
    open_ = true;
    return true;
}

void Store::close() {
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
    open_ = false;
}

Store::Transaction::Transaction(Store& s) : store_(s) {
    if (store_.db_) sqlite3_exec(store_.db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr);
}

Store::Transaction::~Transaction() {
    if (!finished_ && store_.db_) sqlite3_exec(store_.db_, "ROLLBACK;", nullptr, nullptr, nullptr);
}

bool Store::Transaction::commit() {
    if (store_.db_) {
        int rc = sqlite3_exec(store_.db_, "COMMIT;", nullptr, nullptr, nullptr);
        finished_ = (rc == SQLITE_OK);
        return finished_;
    }
    finished_ = true;
    return true;
}

bool Store::exec(const std::string& sql) {
    return db_ && sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK;
}

namespace {

bool bindRow(sqlite3_stmt* stmt, size_t start, const FileRow& row) {
    if (sqlite3_bind_text(stmt, static_cast<int>(start), row.path.c_str(), -1,
            SQLITE_TRANSIENT) != SQLITE_OK) {
        return false;
    }
    if (sqlite3_bind_blob(stmt, static_cast<int>(start + 1), row.hash.data(), 32,
            SQLITE_TRANSIENT) != SQLITE_OK) {
        return false;
    }
    if (sqlite3_bind_int64(stmt, static_cast<int>(start + 2), static_cast<int64_t>(row.size)) !=
        SQLITE_OK) {
        return false;
    }
    if (sqlite3_bind_int64(stmt, static_cast<int>(start + 3), static_cast<int64_t>(row.mtime)) !=
        SQLITE_OK) {
        return false;
    }
    if (sqlite3_bind_text(stmt, static_cast<int>(start + 4), syncStateName(row.sync_state),
            -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        return false;
    }
    if (sqlite3_bind_blob(stmt, static_cast<int>(start + 5), row.base_hash.data(), 32,
            SQLITE_TRANSIENT) != SQLITE_OK) {
        return false;
    }
    if (sqlite3_bind_int(stmt, static_cast<int>(start + 6), row.deleted ? 1 : 0) != SQLITE_OK) {
        return false;
    }
    if (sqlite3_bind_int(stmt, static_cast<int>(start + 7), row.is_dir ? 1 : 0) != SQLITE_OK) {
        return false;
    }
    return true;
}

bool readRow(sqlite3_stmt* stmt, FileRow& row) {
    row.path = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
    const void* hash = sqlite3_column_blob(stmt, 1);
    if (hash) std::memcpy(row.hash.data(), hash, 32);
    row.size = static_cast<uint64_t>(sqlite3_column_int64(stmt, 2));
    row.mtime = static_cast<uint64_t>(sqlite3_column_int64(stmt, 3));
    row.sync_state = parseSyncState(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 4)));
    const void* bh = sqlite3_column_blob(stmt, 5);
    if (bh) std::memcpy(row.base_hash.data(), bh, 32);
    row.deleted = sqlite3_column_int(stmt, 6) != 0;
    row.is_dir = sqlite3_column_int(stmt, 7) != 0;
    return true;
}

}  // namespace

bool Store::upsertFile(const FileRow& row) {
    if (!open_) return false;
    const char* sql = "INSERT INTO files(path, hash, size, mtime, sync_state, base_hash, deleted, is_dir)"
                      " VALUES(?1,?2,?3,?4,?5,?6,?7,?8)"
                      " ON CONFLICT(path) DO UPDATE SET hash=excluded.hash, size=excluded.size,"
                      " mtime=excluded.mtime, sync_state=excluded.sync_state,"
                      " base_hash=excluded.base_hash, deleted=excluded.deleted,"
                      " is_dir=excluded.is_dir;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    bool ok = bindRow(stmt, 1, row) && sqlite3_step(stmt) == SQLITE_DONE;
    sqlite3_finalize(stmt);
    return ok;
}

std::optional<FileRow> Store::getFile(const std::string& path) {
    if (!open_) return std::nullopt;
    const char* sql = "SELECT path, hash, size, mtime, sync_state, base_hash, deleted, is_dir"
                      " FROM files WHERE path = ?1;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return std::nullopt;
    bool ok = sqlite3_bind_text(stmt, 1, path.c_str(), -1, SQLITE_TRANSIENT) == SQLITE_OK;
    std::optional<FileRow> row;
    if (ok && sqlite3_step(stmt) == SQLITE_ROW) {
        FileRow r;
        readRow(stmt, r);
        row = std::move(r);
    }
    sqlite3_finalize(stmt);
    return row;
}

bool Store::hasFile(const std::string& path) {
    return getFile(path).has_value();
}

std::vector<FileRow> Store::allFiles() const {
    std::vector<FileRow> rows;
    if (!open_) return rows;
    const char* sql = "SELECT path, hash, size, mtime, sync_state, base_hash, deleted, is_dir"
                      " FROM files;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return rows;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        FileRow r;
        readRow(stmt, r);
        rows.push_back(std::move(r));
    }
    sqlite3_finalize(stmt);
    return rows;
}

bool Store::deleteRow(const std::string& path) {
    if (!open_) return false;
    const char* sql = "DELETE FROM files WHERE path = ?1;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    bool ok = sqlite3_bind_text(stmt, 1, path.c_str(), -1, SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_DONE;
    sqlite3_finalize(stmt);
    return ok;
}

bool Store::markDeleted(const std::string& path) {
    if (!open_) return false;
    const char* sql = "UPDATE files SET deleted = 1, sync_state = 'NEEDS_UPDATE'"
                      " WHERE path = ?1 AND deleted = 0;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    bool ok = sqlite3_bind_text(stmt, 1, path.c_str(), -1, SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_DONE;
    sqlite3_finalize(stmt);
    return ok;
}

void Store::setSyncState(const std::string& path, SyncState state) {
    if (!open_) return;
    const char* sql = "UPDATE files SET sync_state = ?1 WHERE path = ?2;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return;
    if (sqlite3_bind_text(stmt, 1, syncStateName(state), -1, SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_bind_text(stmt, 2, path.c_str(), -1, SQLITE_TRANSIENT) == SQLITE_OK) {
        (void)sqlite3_step(stmt);
    }
    sqlite3_finalize(stmt);
}

void Store::setBaseHash(const std::string& path, const std::array<uint8_t, 32>& hash) {
    if (!open_) return;
    const char* sql = "UPDATE files SET base_hash = ?1 WHERE path = ?2;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return;
    if (sqlite3_bind_blob(stmt, 1, hash.data(), 32, SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_bind_text(stmt, 2, path.c_str(), -1, SQLITE_TRANSIENT) == SQLITE_OK) {
        (void)sqlite3_step(stmt);
    }
    sqlite3_finalize(stmt);
}

void Store::putMeta(const std::string& key, const std::string& value) {
    if (!open_) return;
    const char* sql = "INSERT INTO meta(key, value) VALUES(?1,?2)"
                      " ON CONFLICT(key) DO UPDATE SET value=excluded.value;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return;
    if (sqlite3_bind_text(stmt, 1, key.c_str(), -1, SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_bind_text(stmt, 2, value.c_str(), -1, SQLITE_TRANSIENT) == SQLITE_OK) {
        (void)sqlite3_step(stmt);
    }
    sqlite3_finalize(stmt);
}

std::optional<std::string> Store::getMeta(const std::string& key) {
    if (!open_) return std::nullopt;
    const char* sql = "SELECT value FROM meta WHERE key = ?1;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return std::nullopt;
    bool ok = sqlite3_bind_text(stmt, 1, key.c_str(), -1, SQLITE_TRANSIENT) == SQLITE_OK;
    std::optional<std::string> value;
    if (ok && sqlite3_step(stmt) == SQLITE_ROW) {
        value = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
    }
    sqlite3_finalize(stmt);
    return value;
}

bool Store::upsertPartial(const std::string& path, uint64_t offset,
    const std::array<uint8_t, 32>& hash) {
    if (!open_) return false;
    const char* sql = "INSERT INTO partial(path, offset, hash) VALUES(?1,?2,?3)"
                      " ON CONFLICT(path) DO UPDATE SET offset=excluded.offset, hash=excluded.hash;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    bool ok =
        sqlite3_bind_text(stmt, 1, path.c_str(), -1, SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_bind_int64(stmt, 2, static_cast<int64_t>(offset)) == SQLITE_OK &&
        sqlite3_bind_blob(stmt, 3, hash.data(), 32, SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_DONE;
    sqlite3_finalize(stmt);
    return ok;
}

std::optional<std::pair<uint64_t, std::array<uint8_t, 32>>> Store::getPartial(
    const std::string& path) {
    if (!open_) return std::nullopt;
    const char* sql = "SELECT offset, hash FROM partial WHERE path = ?1;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return std::nullopt;
    bool ok = sqlite3_bind_text(stmt, 1, path.c_str(), -1, SQLITE_TRANSIENT) == SQLITE_OK;
    std::optional<std::pair<uint64_t, std::array<uint8_t, 32>>> out;
    if (ok && sqlite3_step(stmt) == SQLITE_ROW) {
        uint64_t offset = static_cast<uint64_t>(sqlite3_column_int64(stmt, 0));
        std::array<uint8_t, 32> hash{};
        const void* hb = sqlite3_column_blob(stmt, 1);
        if (hb) std::memcpy(hash.data(), hb, 32);
        out = std::make_pair(offset, hash);
    }
    sqlite3_finalize(stmt);
    return out;
}

bool Store::deletePartial(const std::string& path) {
    if (!open_) return false;
    const char* sql = "DELETE FROM partial WHERE path = ?1;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
    bool ok = sqlite3_bind_text(stmt, 1, path.c_str(), -1, SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_DONE;
    sqlite3_finalize(stmt);
    return ok;
}

}  // namespace store