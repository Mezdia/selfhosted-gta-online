#include "lso/rosops.hpp"

#include "lso/responders.hpp"
#include "lso/runtime.hpp"
#include "lso/xmlbuilder.hpp"

#include <sqlite3.h>

#include <ctime>
#include <string>

namespace lso::social {

namespace {

using namespace lso::xmlb;
using lso::http::Response;
using middleware::RequestContext;

std::string clanTagOf(const RequestContext& context) {
    sqlite3* db = runtime::db();
    sqlite3_stmt* statement = nullptr;
    const char* sql = "SELECT clan_tag FROM users WHERE id = ?1";
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(statement, 1, context.session.userId.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(statement) == SQLITE_ROW) {
            const unsigned char* text = sqlite3_column_text(statement, 0);
            const std::string tag = text ? reinterpret_cast<const char*>(text) : "LSO";
            sqlite3_finalize(statement);
            return tag;
        }
        sqlite3_finalize(statement);
    }
    return "LSO";
}

} // namespace

void handleFriendsGetFriends(const RequestContext& context, Response& response) {
    // Solo console: an empty friends list with the reference envelope.
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "GetFriends");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("Count").text(static_cast<std::int64_t>(0)));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleInboxGetUnreadMessages(const RequestContext& context, Response& response) {
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "GetUnreadMessages");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("Count").text(static_cast<std::int64_t>(0)));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleInboxMarkRead(const RequestContext& context, Response& response) {
    response.status = 200;
}

void handleInboxPostMessage(const RequestContext& context, Response& response) {
    response.status = 200;
}

void handleGetPlayerAchievements(const RequestContext& context, Response& response) {
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "GetPlayerAchievements");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("Achievements").attr("Count", static_cast<std::int64_t>(0)));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleAchievementsSync(const RequestContext& context, Response& response) {
    const std::string xml =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?> <Response ms=\"0\"> <Status>1<Status> </Response>";
    lso::responders::sendText(200, xml, response);
}

void handleClansMinimal(const RequestContext& context, Response& response) {
    // The reference serves a single-member clan with the user's tag.
    const std::string tag = clanTagOf(context);
    const std::string xml =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<Response xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" "
        "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns=\"ClanMembershipResponse\" ms=\"10\">\n"
        "  <Status>1</Status>\n"
        "  <Members Count=\"1\" MaxCount=\"1\">\n"
        "    <Membership Id=\"245325077\" IsPrimary=\"true\" JoinedTimePosix=\"1679776838\">\n"
        "      <Clan Id=\"68330145\" Name=\"" + tag + "\" Tag=\"" + tag + "\" Motto=\"" + tag +
        "\" IsSystemClan=\"0\" IsOpenClan=\"0\" CreatedTimePosix=\"1679776207\" MemberCount=\"1\" "
        "Colors=\"Black\" IsVerifiedClan=\"0\"/>\n"
        "      <Rank Id=\"115134229\" Name=\"Leader\" RankOrder=\"0\" SystemFlags=\"9223372036854775807\"/>\n"
        "    </Membership>\n"
        "  </Members>\n"
        "</Response>";
    lso::responders::sendXml(200, xml, response);
}

void handleLeaderboardReadByCrews(const RequestContext& context, Response& response) {
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "LeaderboardReadByCrewsResponse");
    responseNode.addChild(Node::element("Status").text("1"));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

} // namespace lso::social
