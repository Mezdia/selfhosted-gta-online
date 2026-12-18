#include "lso/authnp.hpp"

#include "lso/localauth.hpp"
#include "lso/notify.hpp"
#include "lso/responders.hpp"
#include "lso/runtime.hpp"
#include "lso/xmlbuilder.hpp"

#include <sqlite3.h>

#include <cctype>
#include <cstdlib>
#include <ctime>

namespace lso::authnp {

namespace {

using namespace lso::xmlb;
using lso::http::Response;
using middleware::RequestContext;

constexpr int kBasePrivileges[] = {
    1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 14, 15, 16, 17, 18, 19, 21, 22, 29, 30,
    31, 32, 33, 34, 100, 101, 102, 109, 110,
};

constexpr const char* kTicketServiceEndpoints[] = {
    "*/Accounts.svc/*",
    "*/Feed.asmx/*",
    "*/Telemetry.asmx/SubmitCompressed",
    "*/Telemetry.asmx/SubmitRealTime",
    "conductor",
    "*/ProfileStats.asmx/*",
    "*/GeoLocation.asmx/*",
    "*/matchmaking.asmx/*",
    "*/ugc.asmx/*",
    "*/Presence.asmx/*",
    "*/Inbox.asmx/*",
    "*/Clans.asmx/*",
    "*/cloudservices/members/*/GTA5/saves/mpstats*",
    "*/Complaint.asmx/*",
    "*/Friends.asmx/*",
};

// Port of normalizeGameVersion from authCrypto.js: "X.Y" anywhere in the
// string, or a bare 50..99 mapped to 1.NN.
std::string normalizeGameVersionInternal(const std::string& rawIn) {
    std::string raw;
    for (char character : rawIn) {
        if (!std::isspace(static_cast<unsigned char>(character))) raw.push_back(character);
    }
    if (raw.empty()) return "";

    for (std::size_t index = 0; index < raw.size(); ++index) {
        std::size_t start = index;
        std::size_t digitsA = 0;
        while (start < raw.size() && raw[start] >= '0' && raw[start] <= '9' && digitsA <= 2) {
            ++start;
            ++digitsA;
        }
        if (digitsA == 0 || digitsA > 2 || start >= raw.size() || raw[start] != '.') continue;
        std::size_t mid = start + 1;
        std::size_t digitsB = 0;
        while (mid < raw.size() && raw[mid] >= '0' && raw[mid] <= '9' && digitsB <= 2) {
            ++mid;
            ++digitsB;
        }
        if (digitsB == 0 || digitsB > 2) continue;
        const bool prevIsDigit = index > 0 && raw[index - 1] >= '0' && raw[index - 1] <= '9';
        const bool nextIsDigit = mid < raw.size() && raw[mid] >= '0' && raw[mid] <= '9';
        if (prevIsDigit || nextIsDigit) continue;
        const int a = std::atoi(raw.substr(index, digitsA).c_str());
        const int b = std::atoi(raw.substr(start + 1, digitsB).c_str());
        return std::to_string(a) + "." + std::to_string(b);
    }

    if (raw.find_first_not_of("0123456789") == std::string::npos) {
        const long value = std::atol(raw.c_str());
        if (value >= 50 && value <= 99) {
            return "1." + std::to_string(value);
        }
    }
    return raw;
}

std::string ticketVersion(const RequestContext& context) {
    // Reference order: x-lso-build header || body gameVersion || user-agent
    // version || config default — the whole expression passes through
    // normalizeGameVersion.
    if (!context.session.gameVersion.empty()) {
        return normalizeGameVersionInternal(context.session.gameVersion);
    }
    const auto field = context.form.fields.find("gameVersion");
    if (field != context.form.fields.end() && !field->second.empty()) {
        return normalizeGameVersionInternal(field->second);
    }
    if (context.session.userAgent.version > 0) {
        return normalizeGameVersionInternal(std::to_string(context.session.userAgent.version));
    }
    return runtime::config().gameBuildDefault;
}

std::string userRowText(sqlite3_stmt* statement, int column) {
    const unsigned char* text = sqlite3_column_text(statement, column);
    return text ? std::string(reinterpret_cast<const char*>(text),
                              static_cast<std::size_t>(sqlite3_column_bytes(statement, column)))
                : std::string();
}

struct UserRow {
    std::string id;
    std::string rockstarId;
    std::string email;
    bool banned = false;
    std::string nickname;
    std::string age;
    std::string blueSphereAccountId;
};

bool loadUserById(const std::string& userId, UserRow& row) {
    sqlite3* db = runtime::db();
    sqlite3_stmt* statement = nullptr;
    const char* sql =
        "SELECT id, rockstar_id, email, banned, np_username, age, blue_sphere_account_id "
        "FROM users WHERE id = ?1";
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(statement, 1, userId.c_str(), static_cast<int>(userId.size()), SQLITE_TRANSIENT);
    const bool found = sqlite3_step(statement) == SQLITE_ROW;
    if (found) {
        row.id = userRowText(statement, 0);
        row.rockstarId = userRowText(statement, 1);
        row.email = userRowText(statement, 2);
        row.banned = sqlite3_column_int(statement, 3) != 0;
        row.nickname = userRowText(statement, 4);
        row.age = userRowText(statement, 5);
        row.blueSphereAccountId = userRowText(statement, 6);
    }
    sqlite3_finalize(statement);
    return found;
}

bool buildTicketXml(const UserRow& user, const std::string& consoleId, const std::string& gameVersion,
                    const std::string& clientIp, std::string& outXml) {
    runtime::SessionMaterial issued;
    if (!runtime::issueUserSession(user.id, consoleId, gameVersion, clientIp, issued)) {
        return false; // caller answers 500, matching the reference's throw path
    }

    // The ROS host the game talks to (the patched loopback address).
    const std::string rosHost = "127.0.0.1";

    Node result = Node::element("Result").arrayStyled();
    result.addChild(Node::element("Status").text(static_cast<std::int64_t>(1)));
    result.addChild(Node::element("Email").text(user.email));
    result.addChild(Node::element("Ticket").text(issued.ticket));
    result.addChild(Node::element("SecsUntilExpiration").text(static_cast<std::int64_t>(runtime::config().ticketTtlSeconds)));
    result.addChild(Node::element("Region").text(static_cast<std::int64_t>(1)));
    result.addChild(Node::element("PlayerAccountId").text(user.blueSphereAccountId.empty() ? user.rockstarId : user.blueSphereAccountId));

    Node privs = Node::element("Privs").arrayStyled();
    for (const int privilege : kBasePrivileges) {
        privs.addChild(Node::element("p")
                           .attr("id", static_cast<std::int64_t>(privilege))
                           .attr("g", "true")
                           .attr("ed", "2147483647000"));
    }
    result.addChild(std::move(privs));

    std::string privilegesCsv;
    for (std::size_t index = 0; index < sizeof(kBasePrivileges) / sizeof(kBasePrivileges[0]); ++index) {
        if (index) privilegesCsv.push_back(',');
        privilegesCsv += std::to_string(kBasePrivileges[index]);
    }
    result.addChild(Node::element("Privileges").text(privilegesCsv));

    Node services = Node::element("Services").arrayStyled();
    services.attr("count", sizeof(kTicketServiceEndpoints) / sizeof(kTicketServiceEndpoints[0]));
    for (const char* endpoint : kTicketServiceEndpoints) {
        Node service = Node::element("Service").arrayStyled();
        service.addChild(Node::element("ep").text(endpoint));
        service.addChild(Node::element("h").text(rosHost));
        services.addChild(std::move(service));
    }
    result.addChild(std::move(services));

    result.addChild(Node::element("SslServices").attr("count", "0"));
    result.addChild(Node::element("DisabledSecurityFlags").text(static_cast<std::int64_t>(255)));

    Node account = Node::element("RockstarAccount").arrayStyled();
    account.addChild(Node::element("RockstarId").text(user.rockstarId));
    account.addChild(Node::element("Age").text(user.age.empty() ? "25" : user.age));
    account.addChild(Node::element("CountryCode").text("US"));
    account.addChild(Node::element("Email").text(user.email));
    account.addChild(Node::element("LanguageCode").text("en-US"));
    account.addChild(Node::element("Nickname").text(user.nickname));
    account.addChild(Node::element("ZipCode").text(""));
    account.addChild(Node::element("AvatarUrl").text(""));
    result.addChild(std::move(account));

    result.addChild(Node::element("SessionId").text(issued.sessionId));
    result.addChild(Node::element("SessionKey").text(issued.sessionKey));
    result.addChild(Node::element("SessionTicket").text(issued.sessionTicket));
    result.addChild(Node::element("CloudKey").text(runtime::config().cloudKey));
    result.addChild(Node::element("PublicIp").text(clientIp));
    result.addChild(Node::element("PosixTime").text(static_cast<std::int64_t>(time(nullptr))));
    result.addChild(Node::element("UseNpAccountIds").text("true"));
    result.addChild(Node::element("IsSubAccount").text("false"));

    outXml = result.render("", true);
    return true;
}

std::string clientIpOf(const RequestContext& context) {
    if (!context.session.forwardedFor.empty()) return context.session.forwardedFor;
    return context.session.clientIp;
}

void handleCreateTicketImpl(const RequestContext& context, Response& response) {
    std::string issuerId;
    {
        const auto field = context.form.fields.find("issuerId");
        if (field != context.form.fields.end()) issuerId = field->second;
    }
    while (!issuerId.empty() && (issuerId.front() == ' ' || issuerId.front() == '\t')) issuerId.erase(issuerId.begin());
    while (!issuerId.empty() && (issuerId.back() == ' ' || issuerId.back() == '\t')) issuerId.pop_back();

    std::string authCode;
    {
        const auto field = context.form.fields.find("authCode");
        if (field != context.form.fields.end()) authCode = field->second;
    }
    while (!authCode.empty() && (authCode.front() == ' ' || authCode.front() == '\t')) authCode.erase(authCode.begin());
    while (!authCode.empty() && (authCode.back() == ' ' || authCode.back() == '\t')) authCode.pop_back();

    const std::string gameVersion = ticketVersion(context);
    std::string userId;

    // The in-process NP-auth hook fills sceNpAuthGetAuthorizationCode
    // results with this sentinel (hooks.cpp fillAuthCode); treat it like
    // an empty code — the loopback-only auto-issue below applies. Any
    // other non-empty code stays on the strict path.
    const bool localSentinel = authCode == "LSO-LOCAL-AUTH";

    if (!authCode.empty() && !localSentinel) {
        // Strict path (unchanged from the reference): a minted one-time
        // code bound to this console must validate. The presence/absence
        // of an issuer id only relaxes the console binding check inside
        // consumeAuthCode; a stale or forged non-empty code is rejected
        // exactly as before.
        // Auth codes bind to the sanitized console id; normalize first.
        const std::string consoleId = runtime::sanitizeConsoleId(issuerId);
        const lso::localauth::AuthResult consumed = lso::localauth::consumeAuthCode(
            authCode, issuerId.empty() ? std::string() : consoleId, gameVersion, userId);
        if (!consumed.ok) {
            responders::sendText(consumed.errorCode == "INVALID_AUTH_CODE" ? 404 : 400,
                                 consumed.errorCode, response);
            return;
        }
    } else if (!issuerId.empty()) {
        // Offline path: the game arrived with NO auth code. In the
        // reference deployment the plugin's injection hook wrote the
        // minted code into the game's login buffer; that hook point is
        // still reverse-engineering-blocked (see docs/remaining-work.md),
        // so on a real console the buffer is always empty here and the
        // strict path could never succeed. This server only ever binds
        // 127.0.0.1 on a single console (project invariant), so a ticket
        // request carrying the game's own issuer id IS the local console:
        // issue the ticket for the provisioned local user, bound to that
        // issuer id. An empty issuer id (undecryptable garbage request)
        // stays a 400 below — only a well-formed game login lands here.
        if (!runtime::ensureLocalUser(userId)) {
            responders::sendText(500, "Internal Server Error", response);
            return;
        }
    } else {
        responders::sendText(400, "Missing console id", response);
        return;
    }

    // Auth codes bind to the sanitized console id; normalize for the ticket
    // row (empty issuer falls back to the local console identity).
    const std::string consoleId = runtime::sanitizeConsoleId(issuerId);

    UserRow user;
    if (!loadUserById(userId, user) || user.banned) {
        responders::sendText(404, "Not Found", response);
        return;
    }

    std::string xml;
    if (!buildTicketXml(user, consoleId, gameVersion, clientIpOf(context), xml)) {
        responders::sendText(500, "Internal Server Error", response);
        return;
    }
    responders::sendXml(200, xml, response);

    // The game just entered the local online mode — show the corner toast
    // once per online session (re-armed on SignOut).
    lso::notify::onlineConnected();
}

} // namespace

std::string normalizeGameVersion(const std::string& raw) {
    return normalizeGameVersionInternal(raw);
}

void handleCreateTicketNp3(const RequestContext& context, Response& response) {
    handleCreateTicketImpl(context, response);
}

void handleCreateTicketNp4(const RequestContext& context, Response& response) {
    handleCreateTicketImpl(context, response);
}

} // namespace lso::authnp
