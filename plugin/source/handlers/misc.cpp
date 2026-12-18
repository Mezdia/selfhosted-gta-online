#include "lso/rosops.hpp"

#include "lso/json_writer.hpp"
#include "lso/localauth.hpp"
#include "lso/responders.hpp"
#include "lso/runtime.hpp"
#include "lso/xmlbuilder.hpp"

#include <sqlite3.h>

#include <cstdlib>
#include <ctime>
#include <string>

namespace lso::miscops {

namespace {

using namespace lso::xmlb;
using lso::http::Response;
using middleware::RequestContext;

std::string fieldOf(const RequestContext& context, const char* key) {
    const auto it = context.form.fields.find(key);
    return it == context.form.fields.end() ? std::string() : it->second;
}

std::string okEnvelope(const std::string& xmlns) {
    return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
           "<Response xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" "
           "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns=\"" +
           xmlns + "\"><Status>1</Status></Response>";
}

} // namespace

void handleGetRelayServers(const RequestContext& context, Response& response) {
    // Solo console: no relay peers; the loopback address keeps the format the
    // game expects without advertising external endpoints.
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "GetRelayServersResponse");
    responseNode.addChild(Node::element("Status").text("1"));
    Node servers = Node::element("RelayServers").arrayStyled();
    servers.attr("Count", static_cast<std::int64_t>(1));
    Node server = Node::element("RelayServer").arrayStyled();
    server.addChild(Node::element("Ip").text("127.0.0.1"));
    server.addChild(Node::element("Port").text(static_cast<std::int64_t>(6677)));
    servers.addChild(std::move(server));
    responseNode.addChild(std::move(servers));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleGetLocationInfoFromIP(const RequestContext& context, Response& response) {
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "GetLocationInfoResponse");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("CountryCode").text("US"));
    responseNode.addChild(Node::element("Region").text("1"));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleTelemetryClientConfig(const RequestContext& context, Response& response) {
    const std::string xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<Response xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" "
        "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns=\"TelemetryClientConfig\">"
        "<Status>1</Status>"
        "<EnableTelemetry>0</EnableTelemetry>"
        "</Response>";
    lso::responders::sendXml(200, xml, response);
}

void handleTelemetrySubmit(const RequestContext& context, Response& response) {
    // Accepted and dropped: telemetry has no destination on a private server.
    lso::responders::sendXml(200, okEnvelope("SubmitTelemetry"), response);
}

void handleComplaint(const RequestContext& context, Response& response) {
    lso::responders::sendText(200,
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<Response xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" "
        "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" ms=\"200\">\n"
        "    <Status>1</Status>\n"
        "</Response>\n", response);
}

void handleAgeAssurance(const RequestContext& context, Response& response) {
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "PlayerStatus");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("AgeAssuranceStatus").text("NotRequired"));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleGetSubscriptionDataPSN(const RequestContext& context, Response& response) {
    const std::string xml =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<Response xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" "
        "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns=\"QueryContent\">\n"
        "  <Status>1</Status>\n"
        "  <Subscription>\n"
        "    <Active>true</Active>\n"
        "    <SubStartTime>2024-11-12T11:52:07-06:00</SubStartTime>\n"
        "    <SubEndTime>2027-11-12T11:52:07-06:00</SubEndTime>\n"
        "  </Subscription>\n"
        "</Response>";
    lso::responders::sendXml(200, xml, response);
}

void handleLegalAcceptedVersion(const RequestContext& context, Response& response) {
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "LegalPolicies");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("AcceptedVersion").text(static_cast<std::int64_t>(1)));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleLicensePlates(const RequestContext& context, Response& response) {
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "GetLicensePlates");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("Plates").attr("Count", static_cast<std::int64_t>(0)));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleLicensePlateIsValid(const RequestContext& context, Response& response) {
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "IsLicensePlateValid");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("IsValid").text("true"));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleCashTransactionsMinimal(const RequestContext& context, Response& response) {
    lso::responders::sendXml(200, okEnvelope("CashTransactions"), response);
}

void handleSocialClubPasswordRequirements(const RequestContext& context, Response& response) {
    lso::responders::sendXml(200, okEnvelope("GetPasswordRequirements"), response);
}

void handleSaveMigrationStatus(const RequestContext& context, Response& response) {
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "SaveMigrationStatus");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("MigrationStatus").text("NotApplicable"));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleSaveMigrationSourceAccounts(const RequestContext& context, Response& response) {
    lso::responders::sendXml(200, okEnvelope("GetSourceAccountsMPResponse"), response);
}

void handleSaveMigrationSinglePlayer(const RequestContext& context, Response& response) {
    lso::responders::sendXml(200, okEnvelope("GetUploadedSingleplayerSaveMetadataResponse"), response);
}

void handleLoginPS4(const RequestContext& context, Response& response) {
    // Port of verifyPS4Login: JSON response mirroring the C++ LoginResponse
    // struct of the old plugin.
    const std::string token = fieldOf(context, "token");
    const std::string consoleId = fieldOf(context, "consoleId");
    const std::string gameVersion = fieldOf(context, "gameVersion");

    lso::json::Value body;
    if (token.empty() || consoleId.empty()) {
        body = lso::json::objectFrom({
            {"status", lso::json::stringFrom("error")},
            {"code", lso::json::stringFrom("INVALID_PARAMETERS")},
            {"username", lso::json::stringFrom("")},
            {"rockstarId", lso::json::numberFrom(0)},
            {"loginCode", lso::json::stringFrom("")},
        });
        lso::responders::sendJson(200, lso::json::write(body), response);
        return;
    }

    const lso::localauth::AuthResult result = lso::localauth::login(consoleId, token, gameVersion);
    if (!result.ok) {
        body = lso::json::objectFrom({
            {"status", lso::json::stringFrom("error")},
            {"code", lso::json::stringFrom(result.errorCode)},
            {"username", lso::json::stringFrom("")},
            {"rockstarId", lso::json::numberFrom(0)},
            {"loginCode", lso::json::stringFrom("")},
        });
        lso::responders::sendJson(200, lso::json::write(body), response);
        return;
    }

    // Resolve the username and Rockstar id for the response (the reference
    // verifyPS4Login returns user.RockstarId; the plugin's LoginResponse
    // struct consumes it).
    std::string username;
    std::int64_t rockstarId = 0;
    {
        sqlite3* db = runtime::db();
        sqlite3_stmt* statement = nullptr;
        const char* sql =
            "SELECT u.np_username, u.rockstar_id FROM console_identities ci JOIN users u ON u.id = ci.user_id "
            "WHERE ci.console_id = ?1";
        if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) == SQLITE_OK) {
            const std::string sanitized = runtime::sanitizeConsoleId(consoleId);
            sqlite3_bind_text(statement, 1, sanitized.c_str(), static_cast<int>(sanitized.size()), SQLITE_TRANSIENT);
            if (sqlite3_step(statement) == SQLITE_ROW) {
                const unsigned char* text = sqlite3_column_text(statement, 0);
                username = text ? reinterpret_cast<const char*>(text) : "";
                rockstarId = sqlite3_column_int64(statement, 1);
                if (username.empty()) {
                    username = "User" + std::to_string(rockstarId);
                }
            }
            sqlite3_finalize(statement);
        }
    }

    body = lso::json::objectFrom({
        {"status", lso::json::stringFrom("success")},
        {"code", lso::json::stringFrom("")},
        {"username", lso::json::stringFrom(username)},
        {"rockstarId", lso::json::numberFrom(static_cast<double>(rockstarId))},
        {"loginCode", lso::json::stringFrom(result.authCode)},
    });
    lso::responders::sendJson(200, lso::json::write(body), response);
}

void handleFeedMinimal(const RequestContext& context, Response& response) {
    lso::responders::sendXml(200, okEnvelope("FeedResponse"), response);
}

void handleAccountsMinimal(const RequestContext& context, Response& response) {
    lso::responders::sendXml(200, okEnvelope("AccountsResponse"), response);
}

void handleConductorMinimal(const RequestContext& context, Response& response) {
    lso::responders::sendXml(200, okEnvelope("ConductorResponse"), response);
}

void handleAppNpp(const RequestContext& context, Response& response) {
    // The dog/car companion JSON stubs from the reference.
    const lso::json::Value body = lso::json::objectFrom({
        {"version", lso::json::numberFrom(1)},
        {"ownerID", lso::json::stringFrom("local")},
    });
    lso::responders::sendJson(200, lso::json::write(body), response);
}

} // namespace lso::miscops
