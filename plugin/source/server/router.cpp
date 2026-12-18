#include "lso/router.hpp"

#include "lso/authnp.hpp"
#include "lso/cloudfiles.hpp"
#include "lso/localauth.hpp"
#include "lso/middleware.hpp"
#include "lso/profilestats.hpp"
#include "lso/responders.hpp"
#include "lso/rosops.hpp"
#include "lso/saves.hpp"

#include <cstring>

namespace lso::router {

namespace {

using lso::http::Request;
using lso::http::Response;
using lso::middleware::RequestContext;
using lso::middleware::RouteHandler;

// Handlers live in source/handlers/*.cpp. Encrypted ROS routes run through
// middleware::wrap (RC4 in/out + session resolution) exactly like the
// reference encryptDecryptMiddleware chain; everything else is plain.
struct RouteEntry {
    const char* method;
    const char* path;
    RouteHandler handler;
};

const RouteEntry encryptedRoutes[] = {
    {"POST", "/gta5/11/gameservices/auth.asmx/CreateTicketNp3", lso::authnp::handleCreateTicketNp3},
    {"POST", "/gta5/11/gameservices/auth.asmx/CreateTicketNp4", lso::authnp::handleCreateTicketNp4},
    {"POST", "/gta5/11/gameservices/auth.asmx/CreateP2PCertificate", lso::p2pcertops::handleCreateP2PCertificate},
    {"POST", "/gta5/11/gameservices/auth.asmx/CreateP2PCertificateCyprus",
     lso::p2pcertops::handleCreateP2PCertificateCyprus},

    {"POST", "/gta5/11/gameservices/ProfileStats.asmx/ReadStatsByGamer2", lso::profilestats::handleReadStatsByGamer2},
    {"POST", "/gta5/11/gameservices/ProfileStats.asmx/ReadStatsByGroups", lso::profilestats::handleReadStatsByGroups},
    {"POST", "/gta5/11/gameservices/ProfileStats.asmx/WriteStats", lso::profilestats::handleWriteStats},
    {"POST", "/gta5/11/gameservices/ProfileStats.asmx/ResetStats", lso::profilestats::handleResetStats},

    {"POST", "/gta5/11/gameservices/matchmaking.asmx/Advertise", lso::matchmaking::handleAdvertise},
    {"POST", "/gta5/11/gameservices/matchmaking.asmx/Update", lso::matchmaking::handleUpdate},
    {"POST", "/gta5/11/gameservices/matchmaking.asmx/Find", lso::matchmaking::handleFind},
    {"POST", "/gta5/11/gameservices/matchmaking.asmx/Unadvertise", lso::matchmaking::handleUnadvertise},
    {"POST", "/gta5/11/gameservices/matchmaking.asmx/UnadvertiseAll", lso::matchmaking::handleUnadvertiseAll},

    {"POST", "/gta5/11/gameservices/Presence.asmx/GetPresenceServers", lso::presence::handleGetPresenceServers},
    {"POST", "/gta5/11/gameservices/Presence.asmx/SetAttributes", lso::presence::handleSetAttributes},
    {"POST", "/gta5/11/gameservices/Presence.asmx/ReplaceAttributes", lso::presence::handleReplaceAttributes},
    {"POST", "/gta5/11/gameservices/Presence.asmx/GetAttributes", lso::presence::handleGetAttributes},
    {"POST", "/gta5/11/gameservices/Presence.asmx/GetAttributesForGamers", lso::presence::handleGetAttributesForGamers},
    {"POST", "/gta5/11/gameservices/Presence.asmx/Query", lso::presence::handleQuery},
    {"POST", "/gta5/11/gameservices/Presence.asmx/QueryWithMaxRecordLength", lso::presence::handleQuery},
    {"POST", "/gta5/11/gameservices/Presence.asmx/GetMessages", lso::presence::handleGetMessages},
    {"POST", "/gta5/11/gameservices/Presence.asmx/Publish", lso::presence::handleSetAttributes},
    {"POST", "/gta5/11/gameservices/Presence.asmx/PostMessageToRecipients", lso::presence::handleSimpleOk},
    {"POST", "/gta5/11/gameservices/Presence.asmx/MultiPostMessage", lso::presence::handleSimpleOk},
    {"POST", "/gta5/11/gameservices/Presence.asmx/Subscribe", lso::presence::handleSimpleOk},
    {"POST", "/gta5/11/gameservices/Presence.asmx/Unsubscribe", lso::presence::handleSimpleOk},
    {"POST", "/gta5/11/gameservices/Presence.asmx/SignOut", lso::presence::handleSignOut},

    {"POST", "/gta5/11/gameservices/ugc.asmx/CheckText", lso::ugcops::handleCheckText},
    {"POST", "/gta5/11/gameservices/ugc.asmx/CreateContent", lso::ugcops::handleCreateContent},
    {"POST", "/gta5/11/gameservices/ugc.asmx/UpdateContent", lso::ugcops::handleUpdateContent},
    {"POST", "/gta5/11/gameservices/ugc.asmx/Publish", lso::ugcops::handlePublish},
    {"POST", "/gta5/11/gameservices/ugc.asmx/SetDeleted", lso::ugcops::handleSetDeleted},
    {"POST", "/gta5/11/gameservices/ugc.asmx/QueryContent", lso::ugcops::handleQueryContent},
    {"POST", "/gta5/11/gameservices/socialclub.asmx/CheckText", lso::ugcops::handleCheckText},

    {"POST", "/gta5/11/gameservices/Friends.asmx/GetFriends", lso::social::handleFriendsGetFriends},
    {"POST", "/gta5/11/gameservices/Friends.asmx/GetFriendsAttributes", lso::social::handleFriendsGetFriends},
    {"POST", "/gta5/11/gameservices/Inbox.asmx/GetUnreadMessages", lso::social::handleInboxGetUnreadMessages},
    {"POST", "/gta5/11/gameservices/Inbox.asmx/MarkRead", lso::social::handleInboxMarkRead},
    {"POST", "/gta5/11/gameservices/Inbox.asmx/MarkMessagesRead", lso::social::handleInboxMarkRead},
    {"POST", "/gta5/11/gameservices/Inbox.asmx/PostMessageToRecipients", lso::social::handleInboxPostMessage},
    {"POST", "/gta5/11/gameservices/achievements.asmx/GetPlayerAchievements", lso::social::handleGetPlayerAchievements},
    {"POST", "/gta5/11/gameservices/achievements.asmx/Synchronize", lso::social::handleAchievementsSync},
    {"POST", "/gta5/11/gameservices/Clans.asmx/GetMine", lso::social::handleClansMinimal},
    {"POST", "/gta5/11/gameservices/Clans.asmx/GetPrimaryClans", lso::social::handleClansMinimal},
    {"POST", "/gta5/11/gameservices/Clans.asmx/GetDesc", lso::social::handleClansMinimal},
    {"POST", "/gta5/11/gameservices/Clans.asmx/GetInvites", lso::social::handleClansMinimal},
    {"POST", "/gta5/11/gameservices/Clans.asmx/SetPrimaryClan", lso::social::handleClansMinimal},
    {"POST", "/gta5/11/gameservices/Clans.asmx/GetMetadataForClan", lso::social::handleClansMinimal},
    {"POST", "/gta5/11/gameservices/Leaderboards.asmx/ReadByCrews", lso::social::handleLeaderboardReadByCrews},

    {"POST", "/gta5/11/gameservices/GeoLocation.asmx/GetRelayServers", lso::miscops::handleGetRelayServers},
    {"POST", "/gta5/11/gameservices/GeoLocation.asmx/GetLocationInfoFromIP", lso::miscops::handleGetLocationInfoFromIP},
    {"POST", "/gta5/11/gameservices/telemetry.asmx/GetTelemetryClientConfig", lso::miscops::handleTelemetryClientConfig},
    {"POST", "/gta5/11/gameservices/telemetry.asmx/SubmitCompressed", lso::miscops::handleTelemetrySubmit},
    {"POST", "/gta5/11/gameservices/telemetry.asmx/SubmitRealTime", lso::miscops::handleTelemetrySubmit},
    {"POST", "/gta5/11/gameservices/Complaint.asmx/WriteComplaint", lso::miscops::handleComplaint},
    {"POST", "/gta5/11/gameservices/AgeAssurance.asmx/PlayerStatus", lso::miscops::handleAgeAssurance},
    {"POST", "/gta5/11/gameservices/entitlements.asmx/GetSubscriptionDataPSN",
     lso::miscops::handleGetSubscriptionDataPSN},
    {"POST", "/gta5/11/gameservices/legalpolicies.asmx/GetAcceptedVersion", lso::miscops::handleLegalAcceptedVersion},
    {"POST", "/gta5/11/gameservices/licenseplates.asmx/Get", lso::miscops::handleLicensePlates},
    {"POST", "/gta5/11/gameservices/licenseplates.asmx/IsValid", lso::miscops::handleLicensePlateIsValid},
    {"POST", "/gta5/11/gameservices/CashTransactions.asmx/GetPackValueUSDE",
     lso::miscops::handleCashTransactionsMinimal},
    {"POST", "/gta5/11/gameservices/CashTransactions.asmx/GetLegalTerritoryRestrictions",
     lso::miscops::handleCashTransactionsMinimal},
    {"POST", "/gta5/11/gameservices/socialclub.asmx/GetPasswordRequirements",
     lso::miscops::handleSocialClubPasswordRequirements},
    {"POST", "/gta5/11/gameservices/SaveMigration.asmx/GetSaveMigrationStatus",
     lso::miscops::handleSaveMigrationStatus},
    {"POST", "/gta5/11/gameservices/SaveMigration.asmx/GetSourceAccountsMP",
     lso::miscops::handleSaveMigrationSourceAccounts},
    {"POST", "/gta5/11/gameservices/SaveMigrationSingleplayer.asmx/GetUploadedSingleplayerSaveMetadata",
     lso::miscops::handleSaveMigrationSinglePlayer},
    {"POST", "/gta5/11/gameservices/Accounts.svc/GetProfile", lso::miscops::handleAccountsMinimal},

    // Cloud services (tunables + news). Save paths carry a member-id segment
    // and are dispatched parametrically below.
    {"GET", "/cloud/11/cloudservices/titles/gta5/ps4/0x1a098062.json", lso::cloudfiles::handleTunables},
    {"GET", "/cloud/11/cloudservices/titles/gta5/ps4/news/news.json",
     [](const RequestContext& context, Response& response) {
         lso::cloudfiles::serveStaticFile("news.json", "application/json", response);
     }},
};

const RouteEntry plainRoutes[] = {
    {"GET", "/healthz",
     [](const RequestContext&, Response& response) { lso::middleware::handleHealthzDirect(response); }},
    {"GET", "/healthz/deep",
     [](const RequestContext&, Response& response) { lso::middleware::handleHealthzDeepDirect(response); }},
    {"POST", "/api/v1/auth/enroll", lso::localauth::handleEnroll},
    {"POST", "/api/v1/auth/login", lso::localauth::handleLogin},
    {"POST", "/api/v1/auth/verify", lso::localauth::handleVerify},
    {"POST", "/loginPS4", lso::miscops::handleLoginPS4},
    {"GET", "/cloud/11/cloudservices/titles/gta5/ps4/check.json",
     [](const RequestContext&, Response& response) {
         lso::cloudfiles::serveStaticFile("check.json", "application/json", response);
     }},
    {"GET", "/cloud/11/cloudservices/titles/gta5/ps4/extraContent/ExtraContentManifest.xml",
     [](const RequestContext&, Response& response) {
         lso::cloudfiles::serveStaticFile("ExtraContentManifest.xml", "application/xml", response);
     }},
    {"GET", "/cloud/11/cloudservices/titles/gta5/ps4/legal/version/version_num.xml",
     [](const RequestContext&, Response& response) {
         lso::cloudfiles::serveStaticFile("version_num.xml", "application/xml", response);
     }},
    {"GET", "/cloud/11/cloudservices/titles/gta5/ps4/store/SCEA/en/commerceData.xml",
     [](const RequestContext&, Response& response) {
         lso::cloudfiles::serveStaticFile("ps4-commerceData.xml", "application/xml", response);
     }},
    {"GET", "/cloud/11/cloudservices/titles/gta5/ps4/store/commerceData.xml",
     [](const RequestContext&, Response& response) {
         lso::cloudfiles::serveStaticFile("ps4-commerceData.xml", "application/xml", response);
     }},
    {"GET", "/cloud/11/cloudservices/members/sc/1/GTA5/dog/appnpps4.json",
     [](const RequestContext&, Response& response) { lso::miscops::handleAppNpp({}, response); }},
    {"GET", "/cloud/11/cloudservices/members/sc/1/GTA5/car/appnpps4.json",
     [](const RequestContext&, Response& response) { lso::miscops::handleAppNpp({}, response); }},
};

bool equalsIgnoreCase(const char* a, const char* b) {
#if defined(_WIN32) && !defined(__ORBIS__)
    return _stricmp(a, b) == 0;
#else
    // Portable across ORBIS and POSIX hosts: _stricmp is MSVC/mingw-only and
    // strcasecmp needs <strings.h>, so fold ASCII case manually everywhere
    // except the Windows host build.
    while (*a && *b) {
        const char ca = *a >= 'A' && *a <= 'Z' ? static_cast<char>(*a - 'A' + 'a') : *a;
        const char cb = *b >= 'A' && *b <= 'Z' ? static_cast<char>(*b - 'A' + 'a') : *b;
        if (ca != cb) return false;
        ++a;
        ++b;
    }
    return *a == *b;
#endif
}

bool startsWithIgnoreCase(const std::string& value, const char* prefix) {
    const std::size_t length = std::strlen(prefix);
    if (value.size() < length) return false;
    return equalsIgnoreCase(value.substr(0, length).c_str(), prefix);
}

// Express decodes path parameters (req.params) before handlers see them;
// mirror that for the parametric save/mission segments.
std::string urlDecodePath(const std::string& value) {
    std::string result;
    result.reserve(value.size());
    for (std::size_t index = 0; index < value.size(); ++index) {
        const char character = value[index];
        if (character == '%' && index + 2 < value.size()) {
            const auto hex = [](char digit) -> int {
                if (digit >= '0' && digit <= '9') return digit - '0';
                if (digit >= 'a' && digit <= 'f') return digit - 'a' + 10;
                if (digit >= 'A' && digit <= 'F') return digit - 'A' + 10;
                return -1;
            };
            const int high = hex(value[index + 1]);
            const int low = hex(value[index + 2]);
            if (high >= 0 && low >= 0) {
                result.push_back(static_cast<char>((high << 4) | low));
                index += 2;
                continue;
            }
        }
        if (character == '+') {
            result.push_back(' ');
        } else {
            result.push_back(character);
        }
    }
    return result;
}

bool matchRoute(const RouteEntry& entry, const Request& request) {
    // Express matches paths case-insensitively by default; the game's actual
    // request casing is not guaranteed, so match the same way.
    if (!equalsIgnoreCase(entry.method, request.method.c_str())) return false;
    return equalsIgnoreCase(entry.path, request.path.c_str());
}

bool findRoute(const RouteEntry* entries, std::size_t count, const Request& request, RouteEntry& out) {
    for (std::size_t index = 0; index < count; ++index) {
        if (matchRoute(entries[index], request)) {
            out = entries[index];
            return true;
        }
    }
    return false;
}

void dispatch(const Request& request, Response& response) {
    const std::string& path = request.path;

    // Save upload/download: /cloud/11/cloudservices/members/{sc|np|xbl}/<id>/GTA5/saves/mpstats[/<file>]
    {
        const std::string prefix = "/cloud/11/cloudservices/members/";
        const std::string suffix = "/gta5/saves/mpstats"; // compared against the lowercased path
        if (startsWithIgnoreCase(path, prefix.c_str())) {
            std::string lowerPath;
            lowerPath.reserve(path.size());
            for (char character : path) {
                lowerPath.push_back(character >= 'A' && character <= 'Z'
                                        ? static_cast<char>(character - 'A' + 'a')
                                        : character);
            }
            const std::size_t suffixPosition = lowerPath.find(suffix);
            if (suffixPosition != std::string::npos) {
                const std::string fileName = path.substr(suffixPosition + suffix.size());
                const bool isPost = equalsIgnoreCase(request.method.c_str(), "POST");
                const bool isGet = equalsIgnoreCase(request.method.c_str(), "GET");
                if (isPost && (fileName.empty() || fileName == "/")) {
                    lso::middleware::wrap(request, response, lso::saves::handleSaveUpload);
                    return;
                }
                if (isGet && fileName.size() > 1) {
                    const std::string safeName = urlDecodePath(fileName.substr(1)); // strip leading '/'
                    lso::middleware::wrap(request, response,
                                          [&safeName](const RequestContext& context, Response& out) {
                                              lso::saves::handleSaveDownload(context, out, safeName);
                                          });
                    return;
                }
            }

            // Profile character image: members/<platform>/<id>/share/gta5/mpchars
            const std::string mpcharsSuffix = "/share/gta5/mpchars";
            const std::size_t mpcharsPosition = lowerPath.find(mpcharsSuffix);
            if (mpcharsPosition != std::string::npos &&
                equalsIgnoreCase(request.method.c_str(), "POST")) {
                lso::middleware::wrap(request, response, lso::saves::handleProfileImageUpload);
                return;
            }
        }
    }

    // Mission payloads: /cloud/11/cloudservices/ugc/gta5mission/<hash>/<file>
    // Photo uploads:  /cloud/11/cloudservices/ugc/gta5photo/upload/<contentId>/<file>
    //                 /ugc/gta5photo/<contentId>/<file>                       (raw POST)
    {
        const std::string missionPrefix = "/cloud/11/cloudservices/ugc/gta5mission/";
        const std::string photoGetPrefix = "/cloud/11/cloudservices/ugc/gta5photo/";
        const std::string photoUploadPrefix = "/cloud/11/cloudservices/ugc/gta5photo/upload/";
        const std::string photoUploadShort = "/ugc/gta5photo/";
        const bool isMission = startsWithIgnoreCase(path, missionPrefix.c_str());
        const bool isPhotoGet = startsWithIgnoreCase(path, photoGetPrefix.c_str());
        const bool isPhotoUploadLong = startsWithIgnoreCase(path, photoUploadPrefix.c_str()) &&
                                       equalsIgnoreCase(request.method.c_str(), "POST");
        const bool isPhotoUploadShort = startsWithIgnoreCase(path, photoUploadShort.c_str()) &&
                                        equalsIgnoreCase(request.method.c_str(), "POST");

        // Snapmatic upload (raw body; both reference URL shapes).
        if (isPhotoUploadLong || isPhotoUploadShort) {
            const std::string prefixUsed = isPhotoUploadLong ? photoUploadPrefix : photoUploadShort;
            const std::string rest = path.substr(prefixUsed.size());
            const std::size_t slash = rest.find('/');
            if (slash != std::string::npos) {
                const std::string contentId = urlDecodePath(rest.substr(0, slash));
                const std::string fileName = urlDecodePath(rest.substr(slash + 1));
                lso::middleware::wrap(request, response,
                                      [&contentId, &fileName](const RequestContext& context, Response& out) {
                                          lso::ugcops::handlePhotoUpload(context, out, contentId, fileName);
                                      });
                return;
            }
        }

        if ((isMission || isPhotoGet) && equalsIgnoreCase(request.method.c_str(), "GET")) {
            const std::string prefixUsed = isMission ? missionPrefix : photoGetPrefix;
            const std::string rest = path.substr(prefixUsed.size());
            const std::size_t slash = rest.find('/');
            if (slash != std::string::npos) {
                const std::string missionHash = urlDecodePath(rest.substr(0, slash));
                const std::string fileName = urlDecodePath(rest.substr(slash + 1));
                lso::middleware::wrap(request, response,
                                      [&](const RequestContext& context, Response& out) {
                                          if (isPhotoGet) {
                                              lso::ugcops::handleGetPhotoFile(context, out, missionHash, fileName);
                                          } else {
                                              lso::ugcops::handleGetMissionFile(context, out, missionHash, fileName);
                                          }
                                      });
                return;
            }
        }
    }

    RouteEntry entry;
    if (findRoute(plainRoutes, sizeof(plainRoutes) / sizeof(plainRoutes[0]), request, entry)) {
        const lso::middleware::RequestContext context = lso::middleware::buildPlainContext(request);
        entry.handler(context, response);
        return;
    }
    if (findRoute(encryptedRoutes, sizeof(encryptedRoutes) / sizeof(encryptedRoutes[0]), request, entry)) {
        lso::middleware::wrap(request, response, entry.handler);
        return;
    }

    response.status = 404;
}

} // namespace

http::Handler routeHandler() {
    return [](const Request& request, Response& response) { dispatch(request, response); };
}

bool isEncryptedRoute(const std::string& method, const std::string& path) {
    Request probe;
    probe.method = method;
    probe.path = path;
    RouteEntry entry;
    return findRoute(encryptedRoutes, sizeof(encryptedRoutes) / sizeof(encryptedRoutes[0]), probe, entry);
}

} // namespace lso::router
