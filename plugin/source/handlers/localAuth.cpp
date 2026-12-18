#include "lso/localauth.hpp"

#include "lso/json_writer.hpp"
#include "lso/responders.hpp"
#include "lso/runtime.hpp"

#include <sqlite3.h>

#include <cstdio>
#include <cstring>
#include <ctime>
#include <utility>

namespace lso::localauth {

namespace {

using json::Value;
using lso::http::Response;
using middleware::RequestContext;

int64_t nowSeconds() {
    return static_cast<int64_t>(time(nullptr));
}

std::string fieldOf(const RequestContext& context, const char* key) {
    const auto it = context.form.fields.find(key);
    return it == context.form.fields.end() ? std::string() : it->second;
}

std::string sanitizeConsole(const std::string& consoleId) {
    return runtime::sanitizeConsoleId(consoleId);
}

void sendError(Response& response, int status, const std::string& code, const std::string& message) {
    const Value body = json::objectFrom({
        {"status", json::stringFrom("error")},
        {"code", json::stringFrom(code)},
        {"message", json::stringFrom(message)},
    });
    responders::sendJson(status, json::write(body), response);
}

void sendOk(Response& response, std::initializer_list<std::pair<std::string, Value>> fields) {
    Value body = json::objectFrom({{"status", json::stringFrom("ok")}});
    for (const auto& field : fields) {
        body.object.push_back(field);
    }
    responders::sendJson(200, json::write(body), response);
}

// Credential validity check with no side effects: unlike login() this never
// mints an auth code, so repeated /auth/verify calls cannot accumulate unused
// one-time codes in auth_codes.
bool credentialValid(const std::string& consoleId, const std::string& credentialToken,
                     std::string& errorCode) {
    sqlite3* db = runtime::db();
    if (!db) {
        errorCode = "RUNTIME_NOT_READY";
        return false;
    }
    sqlite3_stmt* statement = nullptr;
    const char* sql =
        "SELECT ac.revoked_at, ci.banned, ci.status FROM auth_credentials ac "
        "JOIN console_identities ci ON ci.id = ac.console_identity_id "
        "WHERE ci.console_id = ?1 AND ac.token_hash = ?2";
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) != SQLITE_OK) {
        errorCode = "RUNTIME_NOT_READY";
        return false;
    }
    sqlite3_bind_text(statement, 1, consoleId.c_str(), static_cast<int>(consoleId.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, credentialToken.c_str(), static_cast<int>(credentialToken.size()), SQLITE_TRANSIENT);
    bool valid = false;
    if (sqlite3_step(statement) == SQLITE_ROW) {
        const bool revoked = sqlite3_column_type(statement, 0) != SQLITE_NULL;
        const bool banned = sqlite3_column_int(statement, 1) != 0;
        const unsigned char* statusText = sqlite3_column_text(statement, 2);
        const std::string status = statusText ? reinterpret_cast<const char*>(statusText) : "";
        valid = !revoked && !banned && status == "active";
    }
    sqlite3_finalize(statement);
    if (!valid) errorCode = "INVALID_CREDENTIAL";
    return valid;
}

} // namespace

AuthResult enroll(const std::string& consoleIdIn, const std::string& gameVersion) {
    AuthResult result;
    const std::string consoleId = sanitizeConsole(consoleIdIn);
    if (consoleId.empty() || consoleId.size() > 128) {
        result.errorCode = "INVALID_PARAMETERS";
        return result;
    }

    sqlite3* db = runtime::db();
    if (!db) {
        result.errorCode = "RUNTIME_NOT_READY";
        return result;
    }

    // Existing active credential?
    sqlite3_stmt* statement = nullptr;
    const char* existingSql =
        "SELECT ac.token_hash, ac.revoked_at FROM auth_credentials ac "
        "JOIN console_identities ci ON ci.id = ac.console_identity_id WHERE ci.console_id = ?1 "
        "ORDER BY ac.created_at DESC LIMIT 1";
    if (sqlite3_prepare_v2(db, existingSql, -1, &statement, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(statement, 1, consoleId.c_str(), static_cast<int>(consoleId.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(statement) == SQLITE_ROW) {
            const unsigned char* token = sqlite3_column_text(statement, 0);
            const bool revoked = sqlite3_column_type(statement, 1) != SQLITE_NULL;
            if (token && !revoked) {
                result.ok = true;
                result.credentialToken = reinterpret_cast<const char*>(token);
                sqlite3_finalize(statement);
                return result;
            }
        }
        sqlite3_finalize(statement);
    }

    std::string userId;
    if (!runtime::ensureLocalUser(userId)) {
        result.errorCode = "RUNTIME_NOT_READY";
        return result;
    }

    // The single-console runtime stores the credential token verbatim in the
    // token_hash column (the console keeps its own copy under /data/lso).
    const std::string token = "cred-" + runtime::randomTokenBase64Url(32);
    const int64_t now = nowSeconds();

    if (sqlite3_prepare_v2(db,
                           "INSERT INTO auth_credentials(id, console_identity_id, token_hash, label, created_at) "
                           "VALUES(?1, (SELECT id FROM console_identities WHERE console_id = ?2), ?3, 'local', ?4)",
                           -1, &statement, nullptr) != SQLITE_OK) {
        result.errorCode = "RUNTIME_NOT_READY";
        return result;
    }
    sqlite3_bind_text(statement, 1, ("cred-" + sanitizeConsole(consoleId) + "-" + std::to_string(now)).c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, consoleId.c_str(), static_cast<int>(consoleId.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 3, token.c_str(), static_cast<int>(token.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 4, now);
    result.ok = sqlite3_step(statement) == SQLITE_DONE;
    sqlite3_finalize(statement);
    if (!result.ok) {
        result.errorCode = "RUNTIME_NOT_READY";
        return result;
    }

    result.credentialToken = token;
    (void)gameVersion;
    return result;
}

AuthResult login(const std::string& consoleIdIn, const std::string& credentialToken,
                 const std::string& gameVersion) {
    AuthResult result;
    const std::string consoleId = sanitizeConsole(consoleIdIn);
    if (consoleId.empty() || credentialToken.empty()) {
        result.errorCode = "INVALID_PARAMETERS";
        return result;
    }

    sqlite3* db = runtime::db();
    if (!db) {
        result.errorCode = "RUNTIME_NOT_READY";
        return result;
    }

    sqlite3_stmt* statement = nullptr;
    const char* sql =
        "SELECT ac.revoked_at, ci.banned, ci.status FROM auth_credentials ac "
        "JOIN console_identities ci ON ci.id = ac.console_identity_id "
        "WHERE ci.console_id = ?1 AND ac.token_hash = ?2";
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) != SQLITE_OK) {
        result.errorCode = "RUNTIME_NOT_READY";
        return result;
    }
    sqlite3_bind_text(statement, 1, consoleId.c_str(), static_cast<int>(consoleId.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, credentialToken.c_str(), static_cast<int>(credentialToken.size()), SQLITE_TRANSIENT);
    bool valid = false;
    if (sqlite3_step(statement) == SQLITE_ROW) {
        const bool revoked = sqlite3_column_type(statement, 0) != SQLITE_NULL;
        const bool banned = sqlite3_column_int(statement, 1) != 0;
        const unsigned char* statusText = sqlite3_column_text(statement, 2);
        const std::string status = statusText ? reinterpret_cast<const char*>(statusText) : "";
        valid = !revoked && !banned && status == "active";
    }
    sqlite3_finalize(statement);

    if (!valid) {
        result.errorCode = "INVALID_CREDENTIAL";
        return result;
    }

    std::string userId;
    if (sqlite3_prepare_v2(db, "SELECT user_id FROM console_identities WHERE console_id = ?1", -1,
                           &statement, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(statement, 1, consoleId.c_str(), static_cast<int>(consoleId.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(statement) == SQLITE_ROW && sqlite3_column_type(statement, 0) != SQLITE_NULL) {
            const unsigned char* text = sqlite3_column_text(statement, 0);
            if (text) userId = reinterpret_cast<const char*>(text);
        }
        sqlite3_finalize(statement);
    }
    if (userId.empty() && !runtime::ensureLocalUser(userId)) {
        result.errorCode = "RUNTIME_NOT_READY";
        return result;
    }

    // Mint the one-time auth code.
    const std::string code = runtime::randomTokenBase64Url(24);
    const int64_t now = nowSeconds();
    if (sqlite3_prepare_v2(db,
                           "INSERT INTO auth_codes(id, code_hash, console_id, user_id, game_version, expires_at, created_at) "
                           "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                           -1, &statement, nullptr) != SQLITE_OK) {
        result.errorCode = "RUNTIME_NOT_READY";
        return result;
    }
    sqlite3_bind_text(statement, 1, ("code-" + code.substr(0, 12)).c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, runtime::hashSecret(code).c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 3, consoleId.c_str(), static_cast<int>(consoleId.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 4, userId.c_str(), static_cast<int>(userId.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 5, gameVersion.c_str(), static_cast<int>(gameVersion.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 6, now + runtime::config().authCodeTtlSeconds);
    sqlite3_bind_int64(statement, 7, now);
    if (sqlite3_step(statement) != SQLITE_DONE) {
        sqlite3_finalize(statement);
        result.errorCode = "RUNTIME_NOT_READY";
        return result;
    }
    sqlite3_finalize(statement);

    result.ok = true;
    result.authCode = code;
    return result;
}

AuthResult consumeAuthCode(const std::string& authCode, const std::string& consoleId,
                           const std::string& gameVersion, std::string& outUserId) {
    AuthResult result;
    if (authCode.empty()) {
        result.errorCode = "INVALID_AUTH_CODE";
        return result;
    }
    sqlite3* db = runtime::db();
    if (!db) {
        result.errorCode = "RUNTIME_NOT_READY";
        return result;
    }
    (void)gameVersion;

    const std::string codeHash = runtime::hashSecret(authCode);
    sqlite3_stmt* statement = nullptr;
    const char* sql =
        "SELECT id, user_id, expires_at, used_at, console_id FROM auth_codes WHERE code_hash = ?1";
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) != SQLITE_OK) {
        result.errorCode = "RUNTIME_NOT_READY";
        return result;
    }
    sqlite3_bind_text(statement, 1, codeHash.c_str(), static_cast<int>(codeHash.size()), SQLITE_TRANSIENT);
    std::string id;
    std::string boundConsole;
    int64_t expiresAt = 0;
    bool used = true;
    bool found = false;
    if (sqlite3_step(statement) == SQLITE_ROW) {
        found = true;
        const unsigned char* text = sqlite3_column_text(statement, 0);
        if (text) id = reinterpret_cast<const char*>(text);
        const unsigned char* userText = sqlite3_column_text(statement, 1);
        if (userText) outUserId = reinterpret_cast<const char*>(userText);
        expiresAt = sqlite3_column_int64(statement, 2);
        used = sqlite3_column_type(statement, 3) != SQLITE_NULL;
        const unsigned char* consoleText = sqlite3_column_text(statement, 4);
        if (consoleText) boundConsole = reinterpret_cast<const char*>(consoleText);
    }
    sqlite3_finalize(statement);

    if (!found || used) {
        result.errorCode = "INVALID_AUTH_CODE";
        return result;
    }
    if (expiresAt <= nowSeconds()) {
        result.errorCode = "AUTH_CODE_EXPIRED";
        return result;
    }
    if (!consoleId.empty() && !boundConsole.empty() && boundConsole != consoleId) {
        result.errorCode = "CONSOLE_MISMATCH";
        return result;
    }
    if (outUserId.empty()) {
        result.errorCode = "INVALID_AUTH_CODE";
        return result;
    }

    // Atomic consume: the used_at IS NULL guard plus sqlite3_changes ensures
    // exactly one caller wins even when host worker threads race on the same
    // code (the SELECT above is only an early-out, not the serialization point).
    if (sqlite3_prepare_v2(db, "UPDATE auth_codes SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL", -1,
                           &statement, nullptr) != SQLITE_OK) {
        result.errorCode = "RUNTIME_NOT_READY";
        return result;
    }
    sqlite3_bind_int64(statement, 1, nowSeconds());
    sqlite3_bind_text(statement, 2, id.c_str(), static_cast<int>(id.size()), SQLITE_TRANSIENT);
    sqlite3_step(statement);
    sqlite3_finalize(statement);
    if (sqlite3_changes(db) != 1) {
        result.errorCode = "INVALID_AUTH_CODE";
        return result;
    }

    result.ok = true;
    return result;
}

// --- HTTP handlers (JSON, unencrypted) ---

void handleEnroll(const RequestContext& context, Response& response) {
    const AuthResult result = enroll(fieldOf(context, "consoleId"), fieldOf(context, "gameVersion"));
    if (!result.ok) {
        sendError(response, 401, result.errorCode, "Enrollment rejected");
        return;
    }
    sendOk(response, {{"credentialToken", json::stringFrom(result.credentialToken)}});
}

void handleLogin(const RequestContext& context, Response& response) {
    const AuthResult result =
        login(fieldOf(context, "consoleId"), fieldOf(context, "credentialToken"), fieldOf(context, "gameVersion"));
    if (!result.ok) {
        sendError(response, 401, result.errorCode, "Login rejected");
        return;
    }
    sendOk(response, {{"authCode", json::stringFrom(result.authCode)}});
}

void handleVerify(const RequestContext& context, Response& response) {
    // Verifies an enrollment credential without minting a code.
    const std::string consoleId = sanitizeConsole(fieldOf(context, "consoleId"));
    const std::string credentialToken = fieldOf(context, "credentialToken");
    if (consoleId.empty() || credentialToken.empty()) {
        sendError(response, 401, "INVALID_PARAMETERS", "Verification failed");
        return;
    }
    std::string errorCode;
    if (!credentialValid(consoleId, credentialToken, errorCode)) {
        sendError(response, 401, errorCode, "Verification failed");
        return;
    }
    sendOk(response, {{"verified", json::boolFrom(true)}});
}

} // namespace lso::localauth
