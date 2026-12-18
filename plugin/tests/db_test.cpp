// Embedded database tests: schema creation, snapshot seeding, and the session
// lifecycle queries the handlers depend on.

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

#include "lso/database.hpp"
#include "lso/paths.hpp"

#include <sqlite3.h>

namespace {

int failures = 0;

void CHECK(bool condition, int line) {
    if (!condition) {
        std::fprintf(stderr, "[FAIL] db_test line %d\n", line);
        std::fflush(stderr);
        ++failures;
    }
}

int64_t scalar(sqlite3* db, const char* sql) {
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) != SQLITE_OK) return -1;
    int64_t value = -1;
    if (sqlite3_step(statement) == SQLITE_ROW) {
        value = sqlite3_column_int64(statement, 0);
    }
    sqlite3_finalize(statement);
    return value;
}

bool exec(sqlite3* db, const char* sql) {
    char* error = nullptr;
    const int result = sqlite3_exec(db, sql, nullptr, nullptr, &error);
    if (error) sqlite3_free(error);
    return result == SQLITE_OK;
}

void writeFile(const std::string& path, const std::string& contents) {
    FILE* file = fopen(path.c_str(), "wb");
    if (!file) return;
    fwrite(contents.data(), 1, contents.size(), file);
    fclose(file);
}

} // namespace

int main() {
    // Fresh runtime root with a tiny content snapshot (base64-per-line JSONL).
    const char* tempRoot = getenv("LSO_TEST_ROOT");
    std::string root = tempRoot ? tempRoot : "test-runtime";
    std::error_code fsError;
    std::filesystem::remove_all(root, fsError);
    lso::paths::setRoot(root);
    lso::paths::ensureDirs();

    // One real record from the legacy snapshot plus a minimal mission record.
    // make-content.mjs writes PLAIN JSON lines (the seeder parses each line
    // directly), so the fixture mirrors that format — the old base64 fixture
    // masked a double-decode bug that crashed the console seed.
    writeFile(lso::paths::statsSeedFile(),
              "{\"Name\":\"ACCEPTED_EULA_VERSION\",\"Hash\":\"252757382\",\"Type\":6,\"RawType\":\"u16\",\"Category\":0,\"Group\":8,\"Dirty\":false,\"IsOnlineData\":false,\"IsProfileStat\":true,\"IsCommunityStat\":false,\"ServerAuthoritative\":false,\"DirtyInThisSession\":false,\"DownloadPriority\":0,\"FlushPriority\":0,\"ReadForRemotePlayers\":false,\"IsCharacterStat\":false,\"IsPlayerStat\":true,\"TriggerEventValueChanged\":false,\"IsProfileSetting\":false,\"BlockReset\":false,\"BlockProfileStatFlush\":false,\"PlayerInventory\":false,\"IsNoSaveStat\":false,\"AlwaysFlush\":false}\n");
    writeFile(lso::paths::ugcSeedFile(),
              "{\"contentId\":\"GITA-001\",\"rootContentId\":\"GITA-001\",\"description\":\"Test job\",\"category\":\"rstar\",\"name\":\"Test Job\",\"isVerified\":true,\"isLegacy\":false,\"isPublished\":true}\n");
    // A tunables snapshot must exist for the build profiles to reference it.
    writeFile(lso::paths::staticDir() + "/tunables02192026.bin", "LSO-TEST-TUNABLES");

    auto& database = lso::db::Database::instance();
    CHECK(database.open(lso::paths::database()), __LINE__);
    CHECK(database.migrate(), __LINE__);
    CHECK(database.seed(), __LINE__);
    // Seeding twice must be idempotent.
    CHECK(database.seed(), __LINE__);

    sqlite3* db = database.handle();
    CHECK(db != nullptr, __LINE__);
    CHECK(scalar(db, "SELECT COUNT(*) FROM stat_lookup") == 1, __LINE__);
    CHECK(scalar(db, "SELECT COUNT(*) FROM ugc") == 1, __LINE__);
    CHECK(scalar(db, "SELECT COUNT(*) FROM game_builds WHERE platform='PS4'") == 2, __LINE__);
    CHECK(scalar(db, "SELECT COUNT(*) FROM tunable_snapshots WHERE build_version='1.57'") == 1, __LINE__);
    CHECK(scalar(db, "SELECT COUNT(*) FROM progression_presets WHERE name='private-starter'") == 1, __LINE__);

    // Hash lookup used by the stats handlers.
    CHECK(lso::db::queryTextExists(db, "SELECT 1 FROM stat_lookup WHERE hash = ?1", "252757382"), __LINE__);
    CHECK(lso::db::queryText(db, "SELECT name FROM stat_lookup WHERE hash = ?1", "252757382") == "ACCEPTED_EULA_VERSION", __LINE__);
    CHECK(lso::db::queryText(db, "SELECT raw_type FROM stat_lookup WHERE hash = ?1", "252757382") == "u16", __LINE__);

    // Session lifecycle: insert a user + ticket, then exercise the queries the
    // middleware port performs.
    CHECK(exec(db,
               "INSERT INTO users(id, rockstar_id, np_username, email, session_id, session_key, session_ticket, ticket, "
               "blue_sphere_account_id, created_at, updated_at) VALUES('u1', 1234567, 'TestPlayer', 'test@lso.local', "
               "'111', 'c2Vzc2lvbmtleQ==', 'st-ticket', 'long-ticket', '1234567', 1, 1)"),
          __LINE__);
    CHECK(exec(db,
               "INSERT INTO auth_tickets(id, ticket_hash, session_ticket_hash, user_id, issued_at, expires_at) "
               "VALUES('t1', 'hash-long-ticket', 'hash-st-ticket', 'u1', 1, 9999999999)"),
          __LINE__);
    CHECK(lso::db::queryText(db, "SELECT id FROM users WHERE session_ticket = ?1", "st-ticket") == "u1", __LINE__);
    CHECK(scalar(db, "SELECT revoked_at IS NULL FROM auth_tickets WHERE session_ticket_hash = 'hash-st-ticket'") == 1,
          __LINE__);

    // Save blob uniqueness contract.
    CHECK(exec(db,
               "INSERT INTO save_blobs(id, user_id, platform, file_name, version, object_key, current, created_at) "
               "VALUES('b1', 'u1', 'PS4', 'mpstats', 1, 'ps4/saveFiles/u1/mpstats/1', 1, 1)"),
          __LINE__);
    CHECK(!exec(db,
                "INSERT INTO save_blobs(id, user_id, platform, file_name, version, object_key, current, created_at) "
                "VALUES('b2', 'u1', 'PS4', 'mpstats', 1, 'other', 1, 2)"),
          __LINE__);

    if (failures == 0) {
        std::fprintf(stderr, "db_test: all checks passed\n");
        return 0;
    }
    return 1;
}
