// Unit tests for the SQLite metadata store (transactions, tombstones,
// partial-transfer resume state).
#include <cstdio>
#include <filesystem>
#include <string>

#include "store/db.h"
#include "test_common.h"
#include "util/buffer.h"
#include "util/sha256.h"

namespace tst {
inline std::string show(store::SyncState s) { return store::syncStateName(s); }
inline std::string show(const store::FileRow& r) {
    return std::string("{path=") + r.path + ",size=" + std::to_string(r.size) + "}";
}
}  // namespace tst

namespace {

std::string tmpDb() {
    return "/tmp/peersync_test_store_" + std::to_string(::getpid()) + ".db";
}
}

store::FileRow rowFor(const std::string& path) {
    store::FileRow r;
    r.path = path;
    r.hash[0] = 1;
    r.hash[1] = 2;
    r.size = 1234;
    r.mtime = 1600000000;
    r.sync_state = store::SyncState::PENDING;
    r.base_hash[0] = 9;
    r.deleted = false;
    r.is_dir = false;
    return r;
}

void test_upsert_and_read() {
    std::filesystem::remove(tmpDb());
    store::Store store(tmpDb());
    CHECK_TRUE(store.open());

    store::Transaction tx(store);
    CHECK_TRUE(store.upsertFile(rowFor("a.txt")));
    CHECK_TRUE(store.upsertFile(rowFor("dir/b.txt")));
    CHECK_TRUE(tx.commit());

    CHECK_TRUE(store.hasFile("a.txt"));
    const auto got = store.getFile("a.txt");
    CHECK_TRUE(got.has_value());
    if (got) {
        CHECK_EQ(got->hash[0], 1);
        CHECK_EQ(got->hash[1], 2);
        CHECK_EQ(got->size, 1234);
        CHECK_EQ(got->sync_state, store::SyncState::PENDING);
    }
    CHECK_FALSE(store.getFile("missing").has_value());
}

void test_sync_state_transitions() {
    std::filesystem::remove(tmpDb());
    store::Store store(tmpDb());
    store.upsertFile(rowFor("a.txt"));

    store.setSyncState("a.txt", store::SyncState::SYNCED);
    store.setBaseHash("a.txt", util::Sha256::ofString("a.txt"));
    const auto got = store.getFile("a.txt");
    CHECK_TRUE(got.has_value());
    if (got) {
        CHECK_EQ(got->sync_state, store::SyncState::SYNCED);
        CHECK_EQ(got->base_hash, util::Sha256::ofString("a.txt"));
    }
}

void test_delete_and_tombstones() {
    std::filesystem::remove(tmpDb());
    store::Store store(tmpDb());
    store.upsertFile(rowFor("gone.txt"));
    CHECK_TRUE(store.hasFile("gone.txt"));

    // Tombstone keeps the row marked deleted (so it never reappears).
    CHECK_TRUE(store.markDeleted("gone.txt"));
    const auto got = store.getFile("gone.txt");
    CHECK_TRUE(got.has_value());
    if (got) CHECK_TRUE(got->deleted);

    // A hard delete removes the row entirely; we must NOT use it for synced
    // paths, only for paths never known.
    CHECK_TRUE(store.deleteRow("gone.txt"));
    CHECK_FALSE(store.hasFile("gone.txt"));
}

void test_atomicity() {
    std::filesystem::remove(tmpDb());
    store::Store store(tmpDb());

    // A transaction that is not committed must roll back.
    {
        store::Transaction tx(store);
        CHECK_TRUE(store.upsertFile(rowFor("will_not_exist.txt")));
        // destruct without commit() -> ROLLBACK (see Transaction dtor in db.cpp)
    }
    CHECK_FALSE(store.hasFile("will_not_exist.txt"));

    {
        store::Transaction tx(store);
        CHECK_TRUE(store.upsertFile(rowFor("yes.txt")));
        tx.commit();
    }
    CHECK_TRUE(store.hasFile("yes.txt"));
}

void test_partial_resume_state() {
    std::filesystem::remove(tmpDb());
    store::Store store(tmpDb());
    const auto hash = util::Sha256::ofString("partial");
    CHECK_TRUE(store.upsertPartial("file.part", 31337, hash));
    const auto got = store.getPartial("file.part");
    CHECK_TRUE(got.has_value());
    if (got) {
        CHECK_EQ(got->first, 31337);
        CHECK_EQ(got->second, hash);
    }
    CHECK_TRUE(store.deletePartial("file.part"));
    CHECK_FALSE(store.getPartial("file.part").has_value());
}

void test_meta_kv() {
    std::filesystem::remove(tmpDb());
    store::Store store(tmpDb());
    store.putMeta("protocol_version", "1");
    CHECK_EQ(store.getMeta("protocol_version"), std::optional<std::string>("1"));
    CHECK_FALSE(store.getMeta("nope").has_value());
}

}  // namespace

int main() {
    std::puts("[test_store]");
    RUN_TEST(test_upsert_and_read);
    RUN_TEST(test_sync_state_transitions);
    RUN_TEST(test_delete_and_tombstones);
    RUN_TEST(test_atomicity);
    RUN_TEST(test_partial_resume_state);
    RUN_TEST(test_meta_kv);
    TEST_SUMMARY();
    std::filesystem::remove(tmpDb());
    return tst::failureCount() == 0 ? 0 : 1;
}