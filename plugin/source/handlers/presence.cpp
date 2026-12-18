#include "lso/rosops.hpp"

#include "lso/notify.hpp"
#include "lso/responders.hpp"
#include "lso/runtime.hpp"
#include "lso/xmlbuilder.hpp"

#include <sqlite3.h>

#include <ctime>
#include <string>
#include <vector>

namespace lso::presence {

namespace {

using namespace lso::xmlb;
using lso::http::Response;
using middleware::RequestContext;

std::string fieldOf(const RequestContext& context, const char* key) {
    const auto it = context.form.fields.find(key);
    return it == context.form.fields.end() ? std::string() : it->second;
}

// ActivePlayer upserts live in runtime::touchActivePlayer, called from the
// middleware on every authenticated request (reference processUserSession).

bool loadPresenceAttributes(const std::string& userId, std::string& outCsv) {
    sqlite3* db = runtime::db();
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT presence_attributes FROM users WHERE id = ?1", -1,
                           &statement, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(statement, 1, userId.c_str(), -1, SQLITE_TRANSIENT);
    bool found = false;
    if (sqlite3_step(statement) == SQLITE_ROW) {
        const unsigned char* text = sqlite3_column_text(statement, 0);
        outCsv = text ? reinterpret_cast<const char*>(text) : "";
        found = true;
    }
    sqlite3_finalize(statement);
    return found;
}

bool savePresenceAttributes(const std::string& userId, const std::string& csv) {
    sqlite3* db = runtime::db();
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, "UPDATE users SET presence_attributes = ?1 WHERE id = ?2", -1,
                           &statement, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(statement, 1, csv.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, userId.c_str(), -1, SQLITE_TRANSIENT);
    const bool ok = sqlite3_step(statement) == SQLITE_DONE;
    sqlite3_finalize(statement);
    return ok;
}

// presenceAttributes stored as comma-separated name=value pairs.
std::string attributeValue(const std::string& csv, const std::string& name) {
    std::size_t position = 0;
    while (position <= csv.size()) {
        std::size_t comma = csv.find(',', position);
        if (comma == std::string::npos) comma = csv.size();
        const std::string pair = csv.substr(position, comma - position);
        position = comma + 1;
        const std::size_t equals = pair.find('=');
        if (equals == std::string::npos) continue;
        if (pair.substr(0, equals) == name) return pair.substr(equals + 1);
    }
    return "";
}

} // namespace

void handleGetPresenceServers(const RequestContext& context, Response& response) {
    // Presence runs in-process on the loopback host.
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "GetPresenceServersResponse");
    responseNode.addChild(Node::element("Status").text("1"));
    Node servers = Node::element("PresenceServers").arrayStyled();
    Node server = Node::element("PresenceServer").arrayStyled();
    server.addChild(Node::element("h").text("127.0.0.1"));
    server.addChild(Node::element("ep").text("/gta5/11/gameservices/Presence.asmx/"));
    servers.addChild(std::move(server));
    responseNode.addChild(std::move(servers));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleSetAttributes(const RequestContext& context, Response& response) {
    const std::string csv = fieldOf(context, "typeNameValueCsv");
    if (!context.session.userId.empty() && !csv.empty()) {
        savePresenceAttributes(context.session.userId, csv);
    }
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "http://services.ros.rockstargames.com/");
    responseNode.addChild(Node::element("Status").text("1"));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleReplaceAttributes(const RequestContext& context, Response& response) {
    handleSetAttributes(context, response);
}

void handleGetAttributes(const RequestContext& context, Response& response) {
    const std::string gamerHandle = fieldOf(context, "gamerHandle");
    const std::string namesCsv = fieldOf(context, "namesCsv");

    std::string attributesCsv;
    if (!context.session.userId.empty()) {
        loadPresenceAttributes(context.session.userId, attributesCsv);
    }

    std::vector<std::string> names;
    {
        std::size_t position = 0;
        while (position <= namesCsv.size()) {
            std::size_t comma = namesCsv.find(',', position);
            if (comma == std::string::npos) comma = namesCsv.size();
            std::string name = namesCsv.substr(position, comma - position);
            position = comma + 1;
            if (!name.empty()) names.push_back(name);
        }
    }

    std::string values;
    for (std::size_t index = 0; index < names.size(); ++index) {
        if (index) values.push_back(',');
        values += names[index] + "," + attributeValue(attributesCsv, names[index]);
    }

    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "GetAttributes");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("Count").text(names.size()));
    responseNode.addChild(Node::element("NameValueCsv").text(values));
    lso::responders::sendXml(200, responseNode.render("", true), response);
    (void)gamerHandle;
}

void handleGetAttributesForGamers(const RequestContext& context, Response& response) {
    // Solo console: only the caller's attributes exist.
    handleGetAttributes(context, response);
}

void handleQuery(const RequestContext& context, Response& response) {
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "Query");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("Count").text(static_cast<std::int64_t>(0)));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleGetMessages(const RequestContext& context, Response& response) {
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "GetMessages");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("Count").text(static_cast<std::int64_t>(0)));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleSignOut(const RequestContext& context, Response& response) {
    if (!context.session.userId.empty()) {
        sqlite3* db = runtime::db();
        const int64_t now = static_cast<int64_t>(time(nullptr));
        sqlite3_stmt* statement = nullptr;
        if (sqlite3_prepare_v2(db, "DELETE FROM active_players WHERE rockstar_id = ?1", -1,
                               &statement, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(statement, 1, std::atoll(context.session.rockstarId.c_str()));
            sqlite3_step(statement);
            sqlite3_finalize(statement);
        }
        if (sqlite3_prepare_v2(db,
                               "UPDATE auth_tickets SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
                               -1, &statement, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(statement, 1, now);
            sqlite3_bind_text(statement, 2, context.session.userId.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(statement);
            sqlite3_finalize(statement);
        }
        // Re-arm the online toast so the next login re-notifies.
        lso::notify::resetOnlineConnected();
    }
    response.status = 200;
}

void handleSimpleOk(const RequestContext& context, Response& response) {
    response.status = 200;
}

} // namespace lso::presence
