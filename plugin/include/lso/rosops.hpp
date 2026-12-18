#pragma once

#include <lso/httpserver.hpp>
#include <lso/middleware.hpp>

namespace lso::matchmaking {

// Game-session advertisement lifecycle (solo console: the local player's own
// session is the only entry).
void handleAdvertise(const middleware::RequestContext& context, http::Response& response);
void handleUpdate(const middleware::RequestContext& context, http::Response& response);
void handleFind(const middleware::RequestContext& context, http::Response& response);
void handleUnadvertise(const middleware::RequestContext& context, http::Response& response);
void handleUnadvertiseAll(const middleware::RequestContext& context, http::Response& response);

} // namespace lso::matchmaking

namespace lso::presence {

void handleGetPresenceServers(const middleware::RequestContext& context, http::Response& response);
void handleSetAttributes(const middleware::RequestContext& context, http::Response& response);
void handleReplaceAttributes(const middleware::RequestContext& context, http::Response& response);
void handleGetAttributes(const middleware::RequestContext& context, http::Response& response);
void handleGetAttributesForGamers(const middleware::RequestContext& context, http::Response& response);
void handleQuery(const middleware::RequestContext& context, http::Response& response);
void handleGetMessages(const middleware::RequestContext& context, http::Response& response);
void handleSignOut(const middleware::RequestContext& context, http::Response& response);
void handleSimpleOk(const middleware::RequestContext& context, http::Response& response);

} // namespace lso::presence

namespace lso::ugcops {

void handleQueryContent(const middleware::RequestContext& context, http::Response& response);
void handleGetMissionFile(const middleware::RequestContext& context, http::Response& response,
                          const std::string& missionHash, const std::string& fileName);
void handleGetPhotoFile(const middleware::RequestContext& context, http::Response& response,
                        const std::string& contentId, const std::string& fileName);
void handlePhotoUpload(const middleware::RequestContext& context, http::Response& response,
                       const std::string& contentId, const std::string& fileName);
void handleCreateContent(const middleware::RequestContext& context, http::Response& response);
void handleUpdateContent(const middleware::RequestContext& context, http::Response& response);
void handlePublish(const middleware::RequestContext& context, http::Response& response);
void handleSetDeleted(const middleware::RequestContext& context, http::Response& response);
void handleCheckText(const middleware::RequestContext& context, http::Response& response);

} // namespace lso::ugcops

namespace lso::social {

void handleFriendsGetFriends(const middleware::RequestContext& context, http::Response& response);
void handleInboxGetUnreadMessages(const middleware::RequestContext& context, http::Response& response);
void handleInboxMarkRead(const middleware::RequestContext& context, http::Response& response);
void handleInboxPostMessage(const middleware::RequestContext& context, http::Response& response);
void handleGetPlayerAchievements(const middleware::RequestContext& context, http::Response& response);
void handleAchievementsSync(const middleware::RequestContext& context, http::Response& response);
void handleClansMinimal(const middleware::RequestContext& context, http::Response& response);
void handleLeaderboardReadByCrews(const middleware::RequestContext& context, http::Response& response);

} // namespace lso::social

namespace lso::p2pcertops {

void handleCreateP2PCertificate(const middleware::RequestContext& context, http::Response& response);
void handleCreateP2PCertificateCyprus(const middleware::RequestContext& context, http::Response& response);

} // namespace lso::p2pcertops

namespace lso::miscops {

void handleGetRelayServers(const middleware::RequestContext& context, http::Response& response);
void handleGetLocationInfoFromIP(const middleware::RequestContext& context, http::Response& response);
void handleTelemetryClientConfig(const middleware::RequestContext& context, http::Response& response);
void handleTelemetrySubmit(const middleware::RequestContext& context, http::Response& response);
void handleComplaint(const middleware::RequestContext& context, http::Response& response);
void handleAgeAssurance(const middleware::RequestContext& context, http::Response& response);
void handleGetSubscriptionDataPSN(const middleware::RequestContext& context, http::Response& response);
void handleLegalAcceptedVersion(const middleware::RequestContext& context, http::Response& response);
void handleLicensePlates(const middleware::RequestContext& context, http::Response& response);
void handleLicensePlateIsValid(const middleware::RequestContext& context, http::Response& response);
void handleCashTransactionsMinimal(const middleware::RequestContext& context, http::Response& response);
void handleSocialClubPasswordRequirements(const middleware::RequestContext& context, http::Response& response);
void handleSaveMigrationStatus(const middleware::RequestContext& context, http::Response& response);
void handleSaveMigrationSourceAccounts(const middleware::RequestContext& context, http::Response& response);
void handleSaveMigrationSinglePlayer(const middleware::RequestContext& context, http::Response& response);
void handleLoginPS4(const middleware::RequestContext& context, http::Response& response);
void handleFeedMinimal(const middleware::RequestContext& context, http::Response& response);
void handleAccountsMinimal(const middleware::RequestContext& context, http::Response& response);
void handleConductorMinimal(const middleware::RequestContext& context, http::Response& response);
void handleAppNpp(const middleware::RequestContext& context, http::Response& response);

} // namespace lso::miscops
