#include "lso/database.hpp"

#include "lso/b64.hpp"
#include "lso/json.hpp"
#include "lso/paths.hpp"
#include "lso/sha256.hpp"
#include "lso/vfs_ps4.hpp"

#if defined(__ORBIS__)
#include "lso/ps4.hpp"
#endif

#include <sqlite3.h>

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <stdexcept>
#include <string>
#include <vector>

namespace lso::db {

namespace {

// Schema subset ported from the reference Prisma model for the PS4-only,
// single-console runtime. Boolean/JSON fields are INTEGER/TEXT, timestamps are
// POSIX seconds.
constexpr const char* kSchema = R"SQL(
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  rockstar_id INTEGER UNIQUE,
  np_username TEXT,
  email TEXT UNIQUE,
  banned INTEGER NOT NULL DEFAULT 0,
  presence_attributes TEXT NOT NULL DEFAULT '',
  session_id TEXT UNIQUE,
  session_key TEXT UNIQUE,
  session_ticket TEXT UNIQUE,
  sc_auth_token TEXT UNIQUE,
  ticket TEXT UNIQUE,
  clan_tag TEXT NOT NULL DEFAULT 'LSO',
  country_code TEXT NOT NULL DEFAULT 'US',
  language_code TEXT NOT NULL DEFAULT 'en-US',
  game_version TEXT NOT NULL DEFAULT '',
  age INTEGER,
  avatar_url TEXT NOT NULL DEFAULT '',
  blue_sphere_account_id TEXT UNIQUE,
  blue_sphere_online_id TEXT UNIQUE,
  console_id TEXT,
  ip_address TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_users_rockstar_id ON users(rockstar_id);
CREATE INDEX IF NOT EXISTS idx_users_bs_account ON users(blue_sphere_account_id);

CREATE TABLE IF NOT EXISTS console_identities (
  id TEXT PRIMARY KEY,
  console_id TEXT UNIQUE,
  platform TEXT NOT NULL DEFAULT 'PS4',
  online_id TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  banned INTEGER NOT NULL DEFAULT 0,
  user_id TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_codes (
  id TEXT PRIMARY KEY,
  code_hash TEXT UNIQUE,
  console_id TEXT,
  user_id TEXT,
  game_version TEXT,
  expires_at INTEGER,
  used_at INTEGER,
  created_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_auth_codes_console ON auth_codes(console_id);

CREATE TABLE IF NOT EXISTS auth_tickets (
  id TEXT PRIMARY KEY,
  ticket_hash TEXT UNIQUE,
  session_ticket_hash TEXT UNIQUE,
  user_id TEXT,
  console_id TEXT,
  game_version TEXT,
  ip_address TEXT NOT NULL DEFAULT '',
  issued_at INTEGER,
  expires_at INTEGER,
  revoked_at INTEGER,
  last_seen_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_auth_tickets_user ON auth_tickets(user_id);

CREATE TABLE IF NOT EXISTS auth_credentials (
  id TEXT PRIMARY KEY,
  console_identity_id TEXT,
  token_hash TEXT UNIQUE,
  label TEXT,
  expires_at INTEGER,
  revoked_at INTEGER,
  last_used_at INTEGER,
  created_at INTEGER
);

CREATE TABLE IF NOT EXISTS game_builds (
  id TEXT PRIMARY KEY,
  platform TEXT NOT NULL DEFAULT 'PS4',
  version TEXT,
  build_id TEXT,
  alias TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  stat_registry TEXT NOT NULL DEFAULT 'legacy',
  tunables_profile TEXT,
  ugc_profile TEXT,
  metadata TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_builds_platform_version ON game_builds(platform, version);

CREATE TABLE IF NOT EXISTS tunable_snapshots (
  id TEXT PRIMARY KEY,
  platform TEXT,
  build_version TEXT,
  source TEXT,
  format TEXT,
  pool_size INTEGER,
  sha256 TEXT,
  object_key TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  metadata TEXT,
  created_at INTEGER,
  updated_at INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_snapshots_unique ON tunable_snapshots(platform, build_version, source);

CREATE TABLE IF NOT EXISTS game_sessions (
  id TEXT PRIMARY KEY,
  match_id TEXT UNIQUE,
  owner TEXT,
  user_id TEXT,
  num_slots INTEGER,
  available_slots INTEGER,
  platform TEXT NOT NULL DEFAULT '',
  game_version TEXT NOT NULL DEFAULT '',
  attrs_json TEXT,
  filter_name TEXT,
  data TEXT,
  expires_at INTEGER,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER,
  updated_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON game_sessions(expires_at);

CREATE TABLE IF NOT EXISTS active_players (
  id TEXT PRIMARY KEY,
  rockstar_id INTEGER,
  platform TEXT,
  last_seen INTEGER,
  UNIQUE(rockstar_id, platform)
);

CREATE TABLE IF NOT EXISTS save_blobs (
  id TEXT PRIMARY KEY,
  user_id TEXT,
  platform TEXT,
  build_version TEXT,
  file_name TEXT,
  version INTEGER,
  object_key TEXT UNIQUE,
  sha256 TEXT,
  size INTEGER,
  current INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER,
  UNIQUE(user_id, platform, file_name, version)
);
CREATE INDEX IF NOT EXISTS idx_save_blobs_current ON save_blobs(user_id, platform, file_name, current);

CREATE TABLE IF NOT EXISTS stat_lookup (
  name TEXT PRIMARY KEY,
  hash TEXT UNIQUE,
  type INTEGER,
  raw_type TEXT,
  category INTEGER,
  grp INTEGER,
  dirty INTEGER,
  is_online_data INTEGER,
  is_profile_stat INTEGER,
  is_community_stat INTEGER,
  server_authoritative INTEGER,
  dirty_in_this_session INTEGER,
  download_priority INTEGER,
  flush_priority INTEGER,
  read_for_remote_players INTEGER,
  is_character_stat INTEGER,
  is_player_stat INTEGER,
  trigger_event_value_changed INTEGER,
  is_profile_setting INTEGER,
  block_reset INTEGER,
  block_profile_stat_flush INTEGER,
  player_inventory INTEGER,
  is_no_save_stat INTEGER,
  always_flush INTEGER
);

CREATE TABLE IF NOT EXISTS ugc (
  content_id TEXT PRIMARY KEY,
  root_content_id TEXT,
  description TEXT,
  data TEXT,
  category TEXT,
  file_version0 INTEGER,
  file_version1 INTEGER,
  file_version2 INTEGER,
  language TEXT,
  username TEXT,
  name TEXT,
  account_id INTEGER,
  created_date TEXT,
  published_date TEXT,
  rockstar_id INTEGER,
  user_id TEXT,
  updated_date TEXT,
  version INTEGER,
  is_verified INTEGER,
  is_legacy INTEGER,
  is_published INTEGER
);
CREATE INDEX IF NOT EXISTS idx_ugc_category ON ugc(category, is_published, updated_date);

CREATE TABLE IF NOT EXISTS ugc_files (
  id TEXT PRIMARY KEY,
  content_id TEXT,
  slot INTEGER,
  version INTEGER NOT NULL DEFAULT 1,
  object_key TEXT UNIQUE,
  sha256 TEXT,
  size INTEGER,
  content_type TEXT,
  is_placeholder INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER,
  UNIQUE(content_id, slot, version)
);

CREATE TABLE IF NOT EXISTS friendships (
  id TEXT PRIMARY KEY,
  requester_id TEXT,
  addressee_id TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at INTEGER,
  updated_at INTEGER,
  UNIQUE(requester_id, addressee_id)
);

CREATE TABLE IF NOT EXISTS inbox_messages (
  id TEXT PRIMARY KEY,
  sender_id TEXT,
  recipient_id TEXT,
  subject TEXT,
  body TEXT,
  read_at INTEGER,
  metadata TEXT,
  created_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_inbox_recipient ON inbox_messages(recipient_id, read_at, created_at);

CREATE TABLE IF NOT EXISTS achievements (
  id INTEGER PRIMARY KEY,
  key TEXT UNIQUE,
  name TEXT,
  description TEXT,
  points INTEGER NOT NULL DEFAULT 0,
  hidden INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS player_achievements (
  id TEXT PRIMARY KEY,
  user_id TEXT,
  achievement_id INTEGER,
  achieved_at INTEGER,
  achieved_offline INTEGER NOT NULL DEFAULT 0,
  UNIQUE(user_id, achievement_id)
);

CREATE TABLE IF NOT EXISTS presence_subscriptions (
  id TEXT PRIMARY KEY,
  user_id TEXT,
  target_rockstar_id INTEGER,
  channel TEXT NOT NULL DEFAULT 'presence',
  created_at INTEGER,
  UNIQUE(user_id, target_rockstar_id, channel)
);

CREATE TABLE IF NOT EXISTS progression_presets (
  id TEXT PRIMARY KEY,
  name TEXT UNIQUE,
  platform TEXT NOT NULL DEFAULT 'PS4',
  game_version TEXT,
  cash INTEGER NOT NULL DEFAULT 0,
  bank INTEGER NOT NULL DEFAULT 0,
  rank INTEGER NOT NULL DEFAULT 1,
  rp INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS news (
  id TEXT PRIMARY KEY,
  story_key TEXT UNIQUE,
  types TEXT NOT NULL DEFAULT '[]',
  date INTEGER,
  expire INTEGER NOT NULL DEFAULT 0,
  title TEXT,
  headline TEXT,
  subtitle TEXT,
  content TEXT,
  url TEXT,
  style TEXT NOT NULL DEFAULT 'gta',
  priority INTEGER NOT NULL DEFAULT 1,
  secondary_priority INTEGER NOT NULL DEFAULT 0,
  tracking_id INTEGER,
  image_path TEXT,
  image_filesize INTEGER,
  image_type TEXT,
  extra_data TEXT,
  language TEXT NOT NULL DEFAULT 'en',
  active INTEGER NOT NULL DEFAULT 1
);
)SQL";

int64_t nowSeconds() {
    return static_cast<int64_t>(time(nullptr));
}

std::string readContentFile(const std::string& path) {
    FILE* file = fopen(path.c_str(), "rb");
    if (!file) return "";
    std::string contents;
    char buffer[65536];
    std::size_t read = 0;
    while ((read = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        contents.append(buffer, read);
    }
    fclose(file);
    return contents;
}

bool getMeta(sqlite3* db, const char* key, std::string& out) {
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT value FROM meta WHERE key = ?1", -1, &statement, nullptr) != SQLITE_OK) {
        return false;
    }
    sqlite3_bind_text(statement, 1, key, -1, SQLITE_TRANSIENT);
    const bool found = sqlite3_step(statement) == SQLITE_ROW;
    if (found) {
        const unsigned char* text = sqlite3_column_text(statement, 0);
        if (text) out = reinterpret_cast<const char*>(text);
    }
    sqlite3_finalize(statement);
    return found;
}

bool setMeta(sqlite3* db, const char* key, const std::string& value) {
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, "INSERT INTO meta(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2", -1, &statement, nullptr) != SQLITE_OK) {
        return false;
    }
    sqlite3_bind_text(statement, 1, key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, value.c_str(), static_cast<int>(value.size()), SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    sqlite3_finalize(statement);
    return ok;
}

// One base64-encoded JSON record per line, matching the reference snapshots.
struct StatRecordInserter {
    sqlite3_stmt* statement = nullptr;

    bool prepare(sqlite3* db) {
        constexpr const char* sql =
            "INSERT OR IGNORE INTO stat_lookup(name, hash, type, raw_type, category, grp, dirty, "
            "is_online_data, is_profile_stat, is_community_stat, server_authoritative, dirty_in_this_session, "
            "download_priority, flush_priority, read_for_remote_players, is_character_stat, is_player_stat, "
            "trigger_event_value_changed, is_profile_setting, block_reset, block_profile_stat_flush, "
            "player_inventory, is_no_save_stat, always_flush) "
            "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24)";
        return sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) == SQLITE_OK;
    }

    bool insert(const json::Value& record) const {
        auto text = [&record](const char* key) -> std::string {
            const json::Value* value = record.find(key);
            return value && value->type == json::Type::String ? value->string : "";
        };
        auto number = [&record](const char* key) -> int64_t {
            const json::Value* value = record.find(key);
            if (!value) return 0;
            if (value->type == json::Type::Number) return static_cast<int64_t>(value->number);
            if (value->type == json::Type::Boolean) return value->boolean ? 1 : 0;
            if (value->type == json::Type::String) return std::strtoll(value->string.c_str(), nullptr, 10);
            return 0;
        };
        auto flag = [&record](const char* key) -> int64_t {
            const json::Value* value = record.find(key);
            return value && value->type == json::Type::Boolean && value->boolean ? 1 : 0;
        };

        sqlite3_reset(statement);
        sqlite3_bind_text(statement, 1, text("Name").c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 2, text("Hash").c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(statement, 3, number("Type"));
        sqlite3_bind_text(statement, 4, text("RawType").c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(statement, 5, number("Category"));
        sqlite3_bind_int64(statement, 6, number("Group"));
        sqlite3_bind_int64(statement, 7, flag("Dirty"));
        sqlite3_bind_int64(statement, 8, flag("IsOnlineData"));
        sqlite3_bind_int64(statement, 9, flag("IsProfileStat"));
        sqlite3_bind_int64(statement, 10, flag("IsCommunityStat"));
        sqlite3_bind_int64(statement, 11, flag("ServerAuthoritative"));
        sqlite3_bind_int64(statement, 12, flag("DirtyInThisSession"));
        sqlite3_bind_int64(statement, 13, number("DownloadPriority"));
        sqlite3_bind_int64(statement, 14, number("FlushPriority"));
        sqlite3_bind_int64(statement, 15, flag("ReadForRemotePlayers"));
        sqlite3_bind_int64(statement, 16, flag("IsCharacterStat"));
        sqlite3_bind_int64(statement, 17, flag("IsPlayerStat"));
        sqlite3_bind_int64(statement, 18, flag("TriggerEventValueChanged"));
        sqlite3_bind_int64(statement, 19, flag("IsProfileSetting"));
        sqlite3_bind_int64(statement, 20, flag("BlockReset"));
        sqlite3_bind_int64(statement, 21, flag("BlockProfileStatFlush"));
        sqlite3_bind_int64(statement, 22, flag("PlayerInventory"));
        sqlite3_bind_int64(statement, 23, flag("IsNoSaveStat"));
        sqlite3_bind_int64(statement, 24, flag("AlwaysFlush"));
        return sqlite3_step(statement) == SQLITE_DONE;
    }
};

struct UgcRecordInserter {
    sqlite3_stmt* statement = nullptr;

    bool prepare(sqlite3* db) {
        constexpr const char* sql =
            "INSERT OR IGNORE INTO ugc(content_id, root_content_id, description, data, category, "
            "file_version0, file_version1, file_version2, language, username, name, account_id, "
            "created_date, published_date, rockstar_id, user_id, updated_date, version, "
            "is_verified, is_legacy, is_published) "
            "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)";
        return sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) == SQLITE_OK;
    }

    bool insert(const json::Value& record) const {
        auto text = [&record](const char* key) -> std::string {
            const json::Value* value = record.find(key);
            return value && value->type == json::Type::String ? value->string : "";
        };
        auto number = [&record](const char* key) -> int64_t {
            const json::Value* value = record.find(key);
            if (!value) return 0;
            if (value->type == json::Type::Number) return static_cast<int64_t>(value->number);
            if (value->type == json::Type::String) return std::strtoll(value->string.c_str(), nullptr, 10);
            return 0;
        };
        auto optionalFlag = [&record](const char* key) -> int64_t {
            const json::Value* value = record.find(key);
            if (!value) return 0;
            if (value->type == json::Type::Boolean) return value->boolean ? 1 : 0;
            if (value->type == json::Type::Number) return static_cast<int64_t>(value->number);
            return 0;
        };

        sqlite3_reset(statement);
        sqlite3_bind_text(statement, 1, text("contentId").c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 2, text("rootContentId").c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 3, text("description").c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 4, text("data").c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 5, text("category").c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(statement, 6, number("fileVersion0"));
        sqlite3_bind_int64(statement, 7, number("fileVersion1"));
        sqlite3_bind_int64(statement, 8, number("fileVersion2"));
        sqlite3_bind_text(statement, 9, text("language").c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 10, text("username").c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 11, text("name").c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(statement, 12, number("accountId"));
        sqlite3_bind_text(statement, 13, text("createdDate").c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 14, text("publishedDate").c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(statement, 15, number("rockstarId"));
        sqlite3_bind_text(statement, 16, text("userId").c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 17, text("updatedDate").c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(statement, 18, number("version"));
        sqlite3_bind_int64(statement, 19, optionalFlag("isVerified"));
        sqlite3_bind_int64(statement, 20, optionalFlag("isLegacy"));
        sqlite3_bind_int64(statement, 21, optionalFlag("isPublished"));
        return sqlite3_step(statement) == SQLITE_DONE;
    }
};

// Loads a base64-per-line JSONL snapshot into the given inserter. A missing
// snapshot is tolerated (handlers degrade gracefully); a malformed one fails.
bool seedJsonl(sqlite3* db, const std::string& path, const StatRecordInserter* statInserter,
               const UgcRecordInserter* ugcInserter, int64_t& inserted) {
    // Stream the snapshot line-by-line instead of slurping the whole file: the
    // stat registry is ~21 MB, and holding it in one std::string while SQLite
    // also allocates its pager/journal exhausted the game-process heap (the
    // boot crashed right at the seed's first BEGIN). fgets keeps peak memory
    // bounded to a single line.
    FILE* file = fopen(path.c_str(), "rb");
    if (!file) {
#if defined(__ORBIS__)
        lso::ps4::log("seedJsonl: open failed (optional) " + path);
#endif
        return true; // optional snapshot
    }

    sqlite3_exec(db, "BEGIN", nullptr, nullptr, nullptr);
#if defined(__ORBIS__)
    lso::ps4::log("seedJsonl: BEGIN done");
#endif
    std::string line;
    char chunk[65536];
    bool ok = true;
    int64_t recordIndex = 0;

    auto processLine = [&]() {
        while (!line.empty() && (line.back() == '\n' || line.back() == '\r' || line.back() == ' ')) {
            line.pop_back();
        }
        if (line.empty()) return;
        // make-content.mjs already base64-decodes the committed snapshots, so
        // each line here is PLAIN JSON (verified: 40,849 stat + 1,125 mission
        // records). Parsing directly is the reference contract; the old
        // base64Decode re-decode threw on the leading '{' outside this try and
        // that exception reached the boot thread as an uncaught exception =>
        // std::terminate => the whole game crashed. Everything that can throw
        // stays inside the guard so a bad line fails the seed closed.
        try {
            const json::Value record = json::parse(line);
            if (statInserter && !statInserter->insert(record)) ok = false;
            if (ugcInserter && !ugcInserter->insert(record)) ok = false;
            if (ok) ++inserted;
        } catch (...) {
            ok = false;
        }
        ++recordIndex;
#if defined(__ORBIS__)
        if (!ok) {
            lso::ps4::logTag("seedJsonl: FAILED at record", static_cast<long>(recordIndex));
        } else if (recordIndex % 1000 == 0) {
            lso::ps4::logTag("seedJsonl: progress", static_cast<long>(recordIndex));
        }
#endif
    };

    while (ok && fgets(chunk, static_cast<int>(sizeof(chunk)), file)) {
        line.append(chunk);
        if (!line.empty() && line.back() == '\n') {
            processLine();
            line.clear();
        }
    }
    if (ok && !line.empty()) processLine(); // final line without a trailing newline
    fclose(file);

    if (ok) {
        sqlite3_exec(db, "COMMIT", nullptr, nullptr, nullptr);
#if defined(__ORBIS__)
        lso::ps4::log("seedJsonl: COMMIT done");
#endif
    } else {
        sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
#if defined(__ORBIS__)
        lso::ps4::log("seedJsonl: ROLLBACK done");
#endif
    }
    return ok;
}

bool seedBuildsAndPresets(sqlite3* db) {
    // Mirror of the reference seedBuildProfiles() for the PS4 scope plus the
    // starter progression preset.
    const char* buildSql =
        "INSERT INTO game_builds(id, platform, version, alias, active, stat_registry, tunables_profile, ugc_profile, metadata) "
        "VALUES(?1, 'PS4', ?2, ?3, 1, 'legacy', 'ps4-candidate-2026', 'ps4-default', ?4) "
        "ON CONFLICT(platform, version) DO UPDATE SET alias = ?3, active = 1, "
        "stat_registry = 'legacy', tunables_profile = 'ps4-candidate-2026', ugc_profile = 'ps4-default'";
    const char* snapshotSql =
        "INSERT INTO tunable_snapshots(id, platform, build_version, source, format, sha256, object_key, active, metadata, created_at, updated_at) "
        "VALUES(?1, 'PS4', ?2, 'ps4-candidate-2026', 'encrypted', ?3, 'tunables02192026.bin', 1, '{\"candidate\":true}', ?4, ?4) "
        "ON CONFLICT(platform, build_version, source) DO UPDATE SET active = 1, sha256 = ?3, object_key = 'tunables02192026.bin'";

    const std::string tunables = readContentFile(paths::staticDir() + "/tunables02192026.bin");
    const std::string tunablesSha = tunables.empty() ? "" : sha256Hex(tunables);

    const int64_t now = nowSeconds();
    const char* presetSql =
        "INSERT INTO progression_presets(id, name, platform, cash, bank, rank, rp, active) "
        "VALUES('preset-private-starter', 'private-starter', 'PS4', 100000, 1000000, 1, 0, 1) "
        "ON CONFLICT(name) DO UPDATE SET cash = 100000, bank = 1000000, rank = 1, rp = 0, active = 1";

    bool ok = true;
    sqlite3_exec(db, "BEGIN", nullptr, nullptr, nullptr);
    {
        sqlite3_stmt* statement = nullptr;
        auto bind = [&](sqlite3_stmt* stmt, int index, const std::string& value) {
            sqlite3_bind_text(stmt, index, value.c_str(), static_cast<int>(value.size()), SQLITE_TRANSIENT);
        };
        const char* versions[2] = {"1.57", "latest"};
        for (int index = 0; index < 2 && ok; ++index) {
            if (sqlite3_prepare_v2(db, buildSql, -1, &statement, nullptr) != SQLITE_OK) { ok = false; break; }
            const std::string id = std::string("build-ps4-") + versions[index];
            bind(statement, 1, id);
            bind(statement, 2, versions[index]);
            bind(statement, 3, index == 1 ? "latest" : "");
            bind(statement, 4, std::string("{\"candidate\":true,\"note\":\"Replace the snapshot when the build-matched file is imported.\"}"));
            ok = sqlite3_step(statement) == SQLITE_DONE;
            sqlite3_finalize(statement);
            if (!ok) break;

            if (tunablesSha.empty()) continue;
            if (sqlite3_prepare_v2(db, snapshotSql, -1, &statement, nullptr) != SQLITE_OK) { ok = false; break; }
            const std::string snapshotId = std::string("snapshot-ps4-") + versions[index];
            bind(statement, 1, snapshotId);
            bind(statement, 2, versions[index]);
            bind(statement, 3, tunablesSha);
            sqlite3_bind_int64(statement, 4, now);
            ok = sqlite3_step(statement) == SQLITE_DONE;
            sqlite3_finalize(statement);
        }
        if (ok) {
            if (sqlite3_prepare_v2(db, presetSql, -1, &statement, nullptr) != SQLITE_OK) {
                ok = false;
            } else {
                ok = sqlite3_step(statement) == SQLITE_DONE;
                sqlite3_finalize(statement);
            }
        }
    }
    if (ok) {
        sqlite3_exec(db, "COMMIT", nullptr, nullptr, nullptr);
    } else {
        sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
    }
    return ok;
}

} // namespace

Database& Database::instance() {
    static Database instance;
    return instance;
}

Database::~Database() {
    if (handle_) {
        sqlite3_close(handle_);
        handle_ = nullptr;
    }
}

bool Database::open(const std::string& file) {
    if (handle_) return true;

    installPs4Vfs();
#if defined(__ORBIS__)
    lso::ps4::log("db: vfs registered; opening " + file);
    {
        // Live heap probe at the exact open boundary: distinguishes "the
        // process malloc is broken now" from a SQLite-specific failure.
        void* probe = malloc(10);
        lso::ps4::logTag("db: malloc(10) probe", probe ? 1 : 0);
        if (probe) free(probe);
    }
#endif

    const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
    // Name the VFS explicitly on ORBIS so the open never depends on the
    // default-VFS slot being set; the host build keeps the platform default.
#if defined(__ORBIS__)
    const char* vfsName = "lso-ps4";
#else
    const char* vfsName = nullptr;
#endif
    const int openRc = sqlite3_open_v2(file.c_str(), &handle_, flags, vfsName);
#if defined(__ORBIS__)
    lso::ps4::logTag("db: open_v2 rc", openRc);
#endif
    if (openRc != SQLITE_OK) {
#if defined(__ORBIS__)
        lso::ps4::log("db: open failed");
        lso::ps4::logTag("db: errcode", handle_ ? sqlite3_errcode(handle_) : -1);
        const char* msg = handle_ ? sqlite3_errmsg(handle_) : "(no handle)";
        lso::ps4::log(std::string("db: errmsg: ") + (msg ? msg : "(null)"));
#endif
        if (handle_) {
            sqlite3_close(handle_);
            handle_ = nullptr;
        }
        return false;
    }
#if defined(__ORBIS__)
    lso::ps4::log("db: opened");
#endif
    sqlite3_busy_timeout(handle_, 5000);
    sqlite3_exec(handle_, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;", nullptr, nullptr, nullptr);
    return true;
}

bool Database::migrate() {
    if (!handle_) return false;
    if (!execScript(handle_, kSchema)) return false;

    std::string version;
    if (!getMeta(handle_, "schema_version", version)) {
        if (!setMeta(handle_, "schema_version", "1")) return false;
    }
    return true;
}

bool Database::seed() {
    if (!handle_) return false;

    std::string seeded;
    if (getMeta(handle_, "seed_version", seeded) && seeded == "1") {
        return true; // already seeded
    }

    // Content snapshots live under <root>/content; the release ships them next
    // to the plugin. Missing files are tolerated so the plugin still boots
    // (handlers degrade gracefully).
    StatRecordInserter statInserter;
    UgcRecordInserter ugcInserter;
    if (!statInserter.prepare(handle_)) return false;
    if (!ugcInserter.prepare(handle_)) return false;

    int64_t statRows = 0;
    int64_t missionRows = 0;
#if defined(__ORBIS__)
    lso::ps4::log("seed: stats phase");
#endif
    const bool statsOk = seedJsonl(handle_, paths::statsSeedFile(), &statInserter, nullptr, statRows);
#if defined(__ORBIS__)
    lso::ps4::log(std::string("seed: stats ") + (statsOk ? "OK" : "FAILED") + " rows=" + std::to_string(statRows));
    lso::ps4::log("seed: missions phase");
#endif
    const bool missionsOk = seedJsonl(handle_, paths::ugcSeedFile(), nullptr, &ugcInserter, missionRows);
#if defined(__ORBIS__)
    lso::ps4::log(std::string("seed: missions ") + (missionsOk ? "OK" : "FAILED") + " rows=" + std::to_string(missionRows));
    lso::ps4::log("seed: builds phase");
#endif
    const bool buildsOk = seedBuildsAndPresets(handle_);
#if defined(__ORBIS__)
    lso::ps4::log(std::string("seed: builds ") + (buildsOk ? "OK" : "FAILED"));
#endif

    if (!statsOk || !missionsOk || !buildsOk) {
        return false;
    }
    return setMeta(handle_, "seed_version", "1");
}

bool execScript(sqlite3* db, const std::string& sql) {
    char* error = nullptr;
    const int result = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &error);
    if (error) {
        sqlite3_free(error);
    }
    return result == SQLITE_OK;
}

bool queryTextExists(sqlite3* db, const char* sql, const std::string& param) {
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(statement, 1, param.c_str(), static_cast<int>(param.size()), SQLITE_TRANSIENT);
    const bool exists = sqlite3_step(statement) == SQLITE_ROW;
    sqlite3_finalize(statement);
    return exists;
}

std::string queryText(sqlite3* db, const char* sql, const std::string& param) {
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) != SQLITE_OK) return "";
    sqlite3_bind_text(statement, 1, param.c_str(), static_cast<int>(param.size()), SQLITE_TRANSIENT);
    std::string value;
    if (sqlite3_step(statement) == SQLITE_ROW) {
        const unsigned char* text = sqlite3_column_text(statement, 0);
        if (text) value = reinterpret_cast<const char*>(text);
    }
    sqlite3_finalize(statement);
    return value;
}

} // namespace lso::db
