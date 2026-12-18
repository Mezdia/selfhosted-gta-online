#include "lso/rosops.hpp"

#include "lso/json.hpp"
#include "lso/json_writer.hpp"
#include "lso/responders.hpp"
#include "lso/runtime.hpp"
#include "lso/xmlbuilder.hpp"

#include <sqlite3.h>

#include <ctime>
#include <string>

namespace lso::matchmaking {

namespace {

using namespace lso::xmlb;
using lso::http::Response;
using middleware::RequestContext;

constexpr int64_t kSessionTtlSeconds = 8 * 3600;

std::string fieldOf(const RequestContext& context, const char* key) {
    const auto it = context.form.fields.find(key);
    return it == context.form.fields.end() ? std::string() : it->second;
}

std::string platformOf(const RequestContext& context) {
    return context.session.platform.empty() ? std::string("PS4") : context.session.platform;
}

std::string versionOf(const RequestContext& context) {
    return context.session.gameVersion.empty() ? runtime::config().gameBuildDefault
                                               : context.session.gameVersion;
}

bool createSession(const RequestContext& context, const std::string& matchId,
                   const std::string& numSlots, const std::string& availableSlots,
                   const std::string& attrsJson, const std::string& sessionData,
                   int64_t expiresAt, std::string& outError) {
    sqlite3* db = runtime::db();
    const int64_t now = static_cast<int64_t>(time(nullptr));
    sqlite3_stmt* statement = nullptr;
    const char* sql =
        "INSERT INTO game_sessions(id, match_id, owner, user_id, num_slots, available_slots, platform, "
        "game_version, attrs_json, filter_name, data, expires_at, active, created_at, updated_at) "
        "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?11, 1, ?12, ?12)";
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) != SQLITE_OK) {
        outError = "prepare failed";
        return false;
    }
    const std::string id = "gs-" + matchId;
    sqlite3_bind_text(statement, 1, id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, matchId.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 3, context.session.rockstarId.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 4, context.session.userId.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 5, std::atoll(numSlots.c_str()));
    sqlite3_bind_int64(statement, 6, std::atoll(availableSlots.c_str()));
    sqlite3_bind_text(statement, 7, platformOf(context).c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 8, versionOf(context).c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 9, attrsJson.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 10, sessionData.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 11, expiresAt);
    sqlite3_bind_int64(statement, 12, now);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    sqlite3_finalize(statement);
    if (!ok) outError = "insert failed";
    return ok;
}

} // namespace

void handleAdvertise(const RequestContext& context, Response& response) {
    const std::string ticket = fieldOf(context, "ticket");
    const std::string numSlots = fieldOf(context, "numSlots");
    const std::string availableSlots = fieldOf(context, "availableSlots");
    const std::string attrsJson = fieldOf(context, "attrsJson");

    if (ticket.empty() || numSlots.empty() || availableSlots.empty() || attrsJson.empty()) {
        lso::responders::sendText(400, "Missing required fields", response);
        return;
    }
    if (context.session.userId.empty()) {
        lso::responders::sendText(404, "User not found", response);
        return;
    }

    // Split session Data out of the attributes object (port of
    // parseAdvertiseAttributes).
    std::string sessionData;
    std::string attrsJsonClean = attrsJson;
    {
        try {
            const lso::json::Value parsed = lso::json::parse(attrsJson);
            if (parsed.type == lso::json::Type::Object) {
                const lso::json::Value* data = parsed.find("Data");
                if (data && data->type == lso::json::Type::String) sessionData = data->string;
                lso::json::Value cleaned = lso::json::objectFrom({});
                for (const auto& entry : parsed.object) {
                    if (entry.first != "Data") cleaned.object.push_back(entry);
                }
                attrsJsonClean = lso::json::write(cleaned);
            }
        } catch (...) {
            lso::responders::sendText(400, "Invalid attributes JSON", response);
            return;
        }
    }

    sqlite3* db = runtime::db();
    const int64_t now = static_cast<int64_t>(time(nullptr));
    const int64_t expiresAt = now + kSessionTtlSeconds;

    // Deactivate any live session for this owner (fresh advertisement).
    {
        sqlite3_stmt* statement = nullptr;
        if (sqlite3_prepare_v2(db,
                               "UPDATE game_sessions SET active = 0, expires_at = ?1, updated_at = ?2 "
                               "WHERE owner = ?3 AND active = 1 AND expires_at > ?2",
                               -1, &statement, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(statement, 1, now + 600);
            sqlite3_bind_int64(statement, 2, now);
            sqlite3_bind_text(statement, 3, context.session.rockstarId.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(statement);
            sqlite3_finalize(statement);
        }
    }

    // matchId: random UUID-shaped id.
    const std::string matchId = runtime::randomTokenBase64Url(16);
    std::string error;
    if (!createSession(context, matchId, numSlots, availableSlots, attrsJsonClean, sessionData, expiresAt, error)) {
        lso::responders::sendText(500, "Internal Server Error", response);
        return;
    }

    // NOTE: the reference uses declaration + utf-8 lowercase inside a literal.
    const std::string xml =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<Response xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" "
        "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns=\"DynamicResponse\">\n"
        "    <Status>1</Status>\n"
        "    <MatchId>" + matchId + "</MatchId>\n"
        "</Response>";
    lso::responders::sendXml(200, xml, response);
}

void handleUpdate(const RequestContext& context, Response& response) {
    const std::string matchId = fieldOf(context, "matchId");
    if (matchId.empty() || context.session.userId.empty()) {
        lso::responders::sendText(400, "Missing matchId", response);
        return;
    }
    sqlite3* db = runtime::db();
    const int64_t now = static_cast<int64_t>(time(nullptr));
    const int64_t expiresAt = now + kSessionTtlSeconds;
    sqlite3_stmt* statement = nullptr;
    const char* sql =
        "UPDATE game_sessions SET available_slots = ?1, attrs_json = ?2, expires_at = ?3, updated_at = ?4 "
        "WHERE match_id = ?5 AND owner = ?6 AND active = 1";
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) == SQLITE_OK) {
        const std::string availableSlots = fieldOf(context, "availableSlots");
        const std::string attrsJson = fieldOf(context, "attrsJson");
        sqlite3_bind_int64(statement, 1, availableSlots.empty() ? 0 : std::atoll(availableSlots.c_str()));
        sqlite3_bind_text(statement, 2, attrsJson.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(statement, 3, expiresAt);
        sqlite3_bind_int64(statement, 4, now);
        sqlite3_bind_text(statement, 5, matchId.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 6, context.session.rockstarId.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(statement);
        sqlite3_finalize(statement);
    }
    const std::string xml =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<Response xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" "
        "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns=\"DynamicResponse\">\n"
        "    <Status>1</Status>\n"
        "</Response>";
    lso::responders::sendXml(200, xml, response);
}

void handleFind(const RequestContext& context, Response& response) {
    if (context.session.userId.empty()) {
        lso::responders::sendText(401, "Unauthorized", response);
        return;
    }
    sqlite3* db = runtime::db();
    const int64_t now = static_cast<int64_t>(time(nullptr));

    // Solo console: return the caller's own live session when present.
    std::string matchId;
    std::string owner;
    std::string data;
    {
        sqlite3_stmt* statement = nullptr;
        const char* sql =
            "SELECT match_id, owner, data FROM game_sessions WHERE active = 1 AND expires_at > ?1 "
            "AND user_id = ?2 ORDER BY created_at DESC LIMIT 1";
        if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(statement, 1, now);
            sqlite3_bind_text(statement, 2, context.session.userId.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(statement) == SQLITE_ROW) {
                auto text = [&](int column) {
                    const unsigned char* value = sqlite3_column_text(statement, column);
                    return value ? std::string(reinterpret_cast<const char*>(value)) : std::string();
                };
                matchId = text(0);
                owner = text(1);
                data = text(2);
            }
            sqlite3_finalize(statement);
        }
    }

    // Reference shape: declaration + tab indent.
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "DynamicResponse");
    responseNode.addChild(Node::element("Status").text(static_cast<std::int64_t>(1)));
    Node results = Node::element("Results").arrayStyled();
    if (!matchId.empty()) {
        Node r = Node::element("R").arrayStyled();
        r.attr("MatchId", matchId);
        r.attr("Owner", owner);
        r.addChild(Node::element("Data").text(data));
        results.addChild(std::move(r));
    }
    responseNode.addChild(std::move(results));

    lso::responders::sendXml(200, responseNode.render("\t", true), response);
}

void handleUnadvertise(const RequestContext& context, Response& response) {
    const std::string matchId = fieldOf(context, "matchId");
    sqlite3* db = runtime::db();
    const int64_t now = static_cast<int64_t>(time(nullptr));
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db,
                           "UPDATE game_sessions SET active = 0, updated_at = ?1 WHERE owner = ?2 "
                           "AND active = 1 AND (?3 = '' OR match_id = ?3)",
                           -1, &statement, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(statement, 1, now);
        sqlite3_bind_text(statement, 2, context.session.rockstarId.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 3, matchId.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(statement);
        sqlite3_finalize(statement);
    }

    const std::string xml =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<Response xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" "
        "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns=\"DynamicResponse\">\n"
        "    <Status>1</Status>\n"
        "</Response>";
    lso::responders::sendXml(200, xml, response);
}

void handleUnadvertiseAll(const RequestContext& context, Response& response) {
    handleUnadvertise(context, response);
}

} // namespace lso::matchmaking
