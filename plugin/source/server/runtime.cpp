#include "lso/runtime.hpp"

#include "lso/b64.hpp"
#include "lso/database.hpp"
#include "lso/paths.hpp"
#include "lso/sha256.hpp"

#include <sqlite3.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <mutex>

#if defined(__ORBIS__)
#include <orbis/libkernel.h>
#include "lso/ps4.hpp"
#else
#include <random>
#endif

namespace lso::runtime {

namespace {

Config g_config;
sqlite3* g_db = nullptr;

int64_t nowSeconds() {
    return static_cast<int64_t>(time(nullptr));
}

bool bindText(sqlite3_stmt* statement, int index, const std::string& value) {
    return sqlite3_bind_text(statement, index, value.c_str(),
                             static_cast<int>(value.size()), SQLITE_TRANSIENT) == SQLITE_OK;
}

bool stepDone(sqlite3_stmt* statement) {
    const int result = sqlite3_step(statement);
    sqlite3_finalize(statement);
    return result == SQLITE_DONE;
}

bool columnText(sqlite3_stmt* statement, int column, std::string& out) {
    const unsigned char* text = sqlite3_column_text(statement, column);
    if (!text) return false;
    out.assign(reinterpret_cast<const char*>(text), static_cast<std::size_t>(sqlite3_column_bytes(statement, column)));
    return true;
}

} // namespace

Config& config() {
    return g_config;
}

sqlite3* db() {
    return g_db;
}

std::string hashSecret(const std::string& value) {
    return sha256Hex(g_config.pepper + ":" + value);
}

bool init() {
#if defined(__ORBIS__)
    // Boot diagnostics: the console has never executed this chain, so every
    // boundary is logged to /data/lso/boot.log — a crash lands the trace
    // between two exact step names.
    lso::ps4::log("runtime: ensureDirs");
#endif
    paths::ensureDirs();
#if defined(__ORBIS__)
    lso::ps4::log("runtime: opening database");
#endif
    if (!g_db) {
        lso::db::Database::instance().open(paths::database());
        g_db = lso::db::Database::instance().handle();
    }
    if (!g_db) return false;
#if defined(__ORBIS__)
    lso::ps4::log("runtime: migrate schema");
#endif
    if (!lso::db::Database::instance().migrate()) return false;
#if defined(__ORBIS__)
    lso::ps4::log("runtime: seed content");
#endif
    if (!lso::db::Database::instance().seed()) return false;
    return true;
}

void fillRandomBytes(uint8_t* out, std::size_t count) {
    // The generators hold mutable static state and host builds serve requests
    // on detached threads — serialize to avoid racy token generation.
    static std::mutex randomMutex;
    const std::lock_guard<std::mutex> lock(randomMutex);
#if defined(__ORBIS__)
    // Xorshift64 seeded from the high-resolution system timer; adequate for
    // session tokens on a single-user console.
    static uint64_t state = 0;
    if (state == 0) {
        state = sceKernelGetProcessTime() | 1u;
    }
    std::size_t index = 0;
    while (index < count) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        std::memcpy(out + index, &state, (count - index) < 8 ? (count - index) : 8);
        index += 8;
    }
#else
    static std::mt19937_64 generator(std::random_device{}());
    std::size_t index = 0;
    while (index < count) {
        const uint64_t value = generator();
        const std::size_t take = (count - index) < 8 ? (count - index) : 8;
        std::memcpy(out + index, &value, take);
        index += take;
    }
#endif
}

std::string randomTokenBase64Url(std::size_t bytes) {
    std::vector<uint8_t> raw(bytes);
    fillRandomBytes(raw.data(), raw.size());
    return base64UrlEncode(raw.data(), raw.size());
}

std::string randomNumericId(int length) {
    std::string value;
    value.reserve(static_cast<std::size_t>(length));
    uint8_t buffer[64];
    fillRandomBytes(buffer, static_cast<std::size_t>(length) < sizeof(buffer)
                                ? static_cast<std::size_t>(length)
                                : sizeof(buffer));
    for (int index = 0; index < length; ++index) {
        const int digit = buffer[index % sizeof(buffer)] % 10;
        value.push_back(static_cast<char>(index == 0 ? ('1' + digit % 9) : ('0' + digit)));
    }
    return value;
}

std::string generateRockstarId() {
    // 1_000_000 .. 2_000_000_000 like the reference.
    uint8_t buffer[8];
    fillRandomBytes(buffer, sizeof(buffer));
    uint64_t value = 0;
    for (int index = 0; index < 8; ++index) {
        value = (value << 8) | buffer[index];
    }
    return std::to_string(1000000 + (value % 1999000000));
}

SessionMaterial generateSessionMaterial() {
    // The reference uses standard base64 (generateBase64Secret) for session
    // material; the RC4 codec decodes SessionKey with that alphabet.
    std::vector<uint8_t> raw;
    SessionMaterial material;
    material.sessionId = randomNumericId(19);
    raw.resize(18);
    fillRandomBytes(raw.data(), raw.size());
    material.sessionKey = base64Encode(raw.data(), raw.size());
    raw.resize(60);
    fillRandomBytes(raw.data(), raw.size());
    material.sessionTicket = base64Encode(raw.data(), raw.size());
    raw.resize(128);
    fillRandomBytes(raw.data(), raw.size());
    material.ticket = base64Encode(raw.data(), raw.size());
    raw.resize(85);
    fillRandomBytes(raw.data(), raw.size());
    material.scAuthToken = base64Encode(raw.data(), raw.size());
    return material;
}

bool issueUserSession(const std::string& userId, const std::string& consoleId,
                      const std::string& gameVersion, const std::string& ipAddress,
                      SessionMaterial& out) {
    if (!g_db) return false;

    // Three attempts on UNIQUE collisions, matching the reference.
    for (int attempt = 0; attempt < 3; ++attempt) {
        const SessionMaterial material = generateSessionMaterial();
        const int64_t now = nowSeconds();
        const int64_t expiresAt = now + config().ticketTtlSeconds;

        bool ok = true;
        sqlite3_exec(g_db, "BEGIN", nullptr, nullptr, nullptr);
        {
            sqlite3_stmt* statement = nullptr;
            // Revoke previous tickets for this user.
            if (sqlite3_prepare_v2(g_db,
                                   "UPDATE auth_tickets SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
                                   -1, &statement, nullptr) == SQLITE_OK) {
                sqlite3_bind_int64(statement, 1, now);
                bindText(statement, 2, userId);
                ok = stepDone(statement);
            } else {
                ok = false;
            }

            // Rotate the user session material.
            if (ok && sqlite3_prepare_v2(g_db,
                                         "UPDATE users SET session_id = ?1, session_key = ?2, session_ticket = ?3, "
                                         "ticket = ?4, sc_auth_token = ?5, game_version = ?6, ip_address = ?7, "
                                         "updated_at = ?8 WHERE id = ?9",
                                         -1, &statement, nullptr) == SQLITE_OK) {
                bindText(statement, 1, material.sessionId);
                bindText(statement, 2, material.sessionKey);
                bindText(statement, 3, material.sessionTicket);
                bindText(statement, 4, material.ticket);
                bindText(statement, 5, material.scAuthToken);
                bindText(statement, 6, gameVersion);
                bindText(statement, 7, ipAddress);
                sqlite3_bind_int64(statement, 8, now);
                bindText(statement, 9, userId);
                ok = stepDone(statement);
            } else {
                ok = false;
            }

            if (ok && sqlite3_prepare_v2(g_db,
                                         "INSERT INTO auth_tickets(id, ticket_hash, session_ticket_hash, user_id, "
                                         "console_id, game_version, ip_address, issued_at, expires_at) "
                                         "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                                         -1, &statement, nullptr) == SQLITE_OK) {
                bindText(statement, 1, "at-" + material.sessionId);
                bindText(statement, 2, hashSecret(material.ticket));
                bindText(statement, 3, hashSecret(material.sessionTicket));
                bindText(statement, 4, userId);
                bindText(statement, 5, consoleId);
                bindText(statement, 6, gameVersion);
                bindText(statement, 7, ipAddress);
                sqlite3_bind_int64(statement, 8, now);
                sqlite3_bind_int64(statement, 9, expiresAt);
                ok = stepDone(statement);
            } else {
                ok = false;
            }
        }
        if (ok) {
            sqlite3_exec(g_db, "COMMIT", nullptr, nullptr, nullptr);
            out = material;
            return true;
        }
        sqlite3_exec(g_db, "ROLLBACK", nullptr, nullptr, nullptr);
    }
    return false;
}

ResolvedSession resolveSession(const std::string& sessionTicket) {
    ResolvedSession result;
    if (sessionTicket.empty() || !g_db) {
        result.reason = "unknown";
        return result;
    }

    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(g_db,
                           "SELECT id, rockstar_id, session_key, banned, np_username, "
                           "blue_sphere_account_id, game_version FROM users WHERE session_ticket = ?1",
                           -1, &statement, nullptr) != SQLITE_OK) {
        result.reason = "unknown";
        return result;
    }
    bindText(statement, 1, sessionTicket);
    std::string userId;
    if (sqlite3_step(statement) == SQLITE_ROW) {
        columnText(statement, 0, userId);
        result.rockstarId = std::to_string(sqlite3_column_int64(statement, 1));
        columnText(statement, 2, result.sessionKey);
        result.banned = sqlite3_column_int(statement, 3) != 0;
        columnText(statement, 4, result.nickname);
        columnText(statement, 5, result.blueSphereAccountId);
        columnText(statement, 6, result.gameVersion);
    }
    sqlite3_finalize(statement);

    if (userId.empty()) {
        result.reason = "unknown";
        return result;
    }
    result.userId = userId;
    if (result.nickname.empty()) {
        result.nickname = "Player" + result.rockstarId;
    }

    // AuthTicket validation (revocation + expiry + ownership).
    const std::string sessionTicketHash = hashSecret(sessionTicket);
    if (sqlite3_prepare_v2(g_db,
                           "SELECT revoked_at, expires_at, user_id FROM auth_tickets WHERE session_ticket_hash = ?1",
                           -1, &statement, nullptr) != SQLITE_OK) {
        result.reason = "unknown";
        return result;
    }
    bindText(statement, 1, sessionTicketHash);
    int64_t revokedAt = 0;
    int64_t expiresAt = 0;
    std::string ticketUserId;
    bool hasTicket = false;
    if (sqlite3_step(statement) == SQLITE_ROW) {
        hasTicket = true;
        revokedAt = sqlite3_column_type(statement, 0) == SQLITE_NULL ? 0 : sqlite3_column_int64(statement, 0);
        expiresAt = sqlite3_column_int64(statement, 1);
        columnText(statement, 2, ticketUserId);
    }
    sqlite3_finalize(statement);

    if (!hasTicket) {
        result.ok = true; // legacy sessions without a ticket row are accepted
        return result;
    }
    if (revokedAt != 0) {
        result.reason = "revoked";
        return result;
    }
    if (expiresAt <= nowSeconds()) {
        result.reason = "expired";
        return result;
    }
    if (ticketUserId != userId) {
        result.reason = "mismatch";
        return result;
    }
    result.ok = true;
    return result;
}

void touchActivePlayer(const std::string& rockstarId, const std::string& platform) {
    if (!g_db || rockstarId.empty() || platform.empty()) return;

    sqlite3_stmt* statement = nullptr;
    const int64_t now = nowSeconds();
    const char* sql =
        "INSERT INTO active_players(id, rockstar_id, platform, last_seen) VALUES(?1, ?2, ?3, ?4) "
        "ON CONFLICT(rockstar_id, platform) DO UPDATE SET last_seen = ?4";
    if (sqlite3_prepare_v2(g_db, sql, -1, &statement, nullptr) != SQLITE_OK) return;
    sqlite3_bind_text(statement, 1, ("ap-" + rockstarId + "-" + platform).c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 2, std::strtoll(rockstarId.c_str(), nullptr, 10));
    sqlite3_bind_text(statement, 3, platform.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 4, now);
    sqlite3_step(statement);
    sqlite3_finalize(statement);
}

std::string sanitizeConsoleId(const std::string& consoleId) {
    std::string sanitized;
    for (char character : consoleId) {
        if ((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
            (character >= '0' && character <= '9')) {
            sanitized.push_back(character);
        }
        if (sanitized.size() >= 24) break;
    }
    return sanitized.empty() ? "localconsole" : sanitized;
}

bool ensureLocalUser(std::string& outUserId) {
    if (!g_db) return false;

    const std::string consoleId =
        config().consoleId.empty() ? "localconsole" : sanitizeConsoleId(config().consoleId);

    // Existing user bound to this console?
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(g_db,
                           "SELECT id, blue_sphere_account_id FROM users WHERE console_id = ?1 ORDER BY created_at LIMIT 1",
                           -1, &statement, nullptr) == SQLITE_OK) {
        bindText(statement, 1, consoleId);
        if (sqlite3_step(statement) == SQLITE_ROW) {
            columnText(statement, 0, outUserId);
            sqlite3_finalize(statement);
            return true;
        }
        sqlite3_finalize(statement);
    }

    // Create the local user (retry on unique collisions like the reference).
    for (int attempt = 0; attempt < 5; ++attempt) {
        const std::string suffix = randomTokenBase64Url(4);
        const std::string rockstarId = generateRockstarId();
        const std::string email = "console-local-" + suffix + "@lso.invalid";
        const std::string nickname = "Player" + rockstarId;
        const SessionMaterial material = generateSessionMaterial();
        const int64_t now = nowSeconds();

        bool created = false;
        std::string userId;
        if (sqlite3_prepare_v2(g_db,
                               "INSERT INTO users(id, rockstar_id, np_username, email, console_id, age, "
                               "country_code, language_code, session_id, session_key, session_ticket, ticket, "
                               "sc_auth_token, created_at, updated_at) "
                               "VALUES(?1,?2,?3,?4,?5,25,'US','en-US',?6,?7,?8,?9,?10,?11,?11)",
                               -1, &statement, nullptr) == SQLITE_OK) {
            userId = "u-" + material.sessionId;
            bindText(statement, 1, userId);
            sqlite3_bind_int64(statement, 2, std::strtoll(rockstarId.c_str(), nullptr, 10));
            bindText(statement, 3, nickname);
            bindText(statement, 4, email);
            bindText(statement, 5, consoleId);
            bindText(statement, 6, material.sessionId);
            bindText(statement, 7, material.sessionKey);
            bindText(statement, 8, material.sessionTicket);
            bindText(statement, 9, material.ticket);
            bindText(statement, 10, material.scAuthToken);
            sqlite3_bind_int64(statement, 11, now);
            created = stepDone(statement);
        }
        if (!created) continue;

        // blue_sphere ids mirror the RockstarId like the reference.
        if (sqlite3_prepare_v2(g_db,
                               "UPDATE users SET blue_sphere_account_id = ?1, blue_sphere_online_id = ?2 WHERE id = ?3",
                               -1, &statement, nullptr) == SQLITE_OK) {
            bindText(statement, 1, rockstarId);
            bindText(statement, 2, nickname);
            bindText(statement, 3, userId);
            stepDone(statement);
        }

        // Console identity row.
        if (sqlite3_prepare_v2(g_db,
                               "INSERT INTO console_identities(id, console_id, platform, online_id, status, user_id, created_at, updated_at) "
                               "VALUES(?1, ?2, 'PS4', ?3, 'active', ?4, ?5, ?5) "
                               "ON CONFLICT(console_id) DO UPDATE SET user_id = ?4, updated_at = ?5",
                               -1, &statement, nullptr) == SQLITE_OK) {
            bindText(statement, 1, "ci-" + consoleId);
            bindText(statement, 2, consoleId);
            bindText(statement, 3, nickname);
            bindText(statement, 4, userId);
            sqlite3_bind_int64(statement, 5, now);
            stepDone(statement);
        }

        outUserId = userId;
        return true;
    }
    return false;
}

} // namespace lso::runtime
