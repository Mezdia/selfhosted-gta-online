#include "lso/profilestats.hpp"

#include "lso/paths.hpp"
#include "lso/responders.hpp"
#include "lso/runtime.hpp"
#include "lso/statscodec.hpp"
#include "lso/xmlbuilder.hpp"

#include <sqlite3.h>

#if defined(__ORBIS__)
#include <orbis/libkernel.h>
#elif defined(_WIN32)
#include <direct.h>
#endif
// POSIX mkdir() declaration for the host branch of writeStatsFile below
// (saves.cpp/ugc.cpp include it the same way; without it the Linux host
// build fails with "'mkdir' was not declared in this scope").
#include <sys/stat.h>

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <map>
#include <string>
#include <vector>

namespace lso::profilestats {

namespace {

using namespace lso::xmlb;
using lso::http::Response;
using middleware::RequestContext;

std::string platformPrefix(const std::string& platform) {
    if (platform == "PS3") return "ps3";
    if (platform == "PS4") return "ps4";
    if (platform == "PS5") return "ps5";
    if (platform == "XBOX360") return "xbox360";
    if (platform == "XBOXONE") return "xboxone";
    if (platform == "PCROS") return "pc";
    return "ps4";
}

std::string statsFilePath(const std::string& platform, const std::string& rockstarId) {
    return paths::statsDir() + "/" + platformPrefix(platform) + "/statsStorage/" + rockstarId +
           "/profileStats.txt";
}

std::string readStatsFile(const std::string& path) {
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

bool writeStatsFile(const std::string& path, const std::string& contents) {
    // Ensure the directory exists (paths::ensureDirs covers store/stats only;
    // per-user subdirectories are created on demand).
    std::string dir = path.substr(0, path.find_last_of('/'));
    for (std::size_t index = 0; index < dir.size(); ++index) {
        if (dir[index] == '/' && index > 0) {
#if defined(__ORBIS__)
            sceKernelMkdir(dir.substr(0, index).c_str(), 0777);
#elif defined(_WIN32)
            _mkdir(dir.substr(0, index).c_str());
#else
            mkdir(dir.substr(0, index).c_str(), 0777);
#endif
        }
    }
#if defined(__ORBIS__)
    sceKernelMkdir(dir.c_str(), 0777);
#elif defined(_WIN32)
    _mkdir(dir.c_str());
#else
    mkdir(dir.c_str(), 0777);
#endif

    FILE* file = fopen(path.c_str(), "wb");
    if (!file) return false;
    const bool ok = fwrite(contents.data(), 1, contents.size(), file) == contents.size();
    fclose(file);
    return ok;
}

std::map<uint32_t, lso::statscodec::StatEntry> loadUserStats(const std::string& platform,
                                                             const std::string& rockstarId) {
    std::map<uint32_t, lso::statscodec::StatEntry> stats;
    const std::string contents = readStatsFile(statsFilePath(platform, rockstarId));
    if (contents.empty()) return stats;
    try {
        for (const lso::statscodec::StatEntry& entry : lso::statscodec::parseStatsBase64(contents)) {
            stats[entry.statId] = entry;
        }
    } catch (...) {
    }
    return stats;
}

struct StatDefinition {
    std::string name;
    int type = 4;
};

std::map<uint32_t, StatDefinition> loadDefinitionsByHashes(const std::vector<uint32_t>& hashes) {
    std::map<uint32_t, StatDefinition> definitions;
    sqlite3* db = runtime::db();
    if (!db || hashes.empty()) return definitions;

    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT hash, name, type FROM stat_lookup WHERE hash = ?1", -1,
                           &statement, nullptr) != SQLITE_OK) {
        return definitions;
    }
    for (uint32_t hash : hashes) {
        sqlite3_reset(statement);
        sqlite3_bind_text(statement, 1, std::to_string(hash).c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(statement) == SQLITE_ROW) {
            StatDefinition definition;
            const unsigned char* name = sqlite3_column_text(statement, 1);
            if (name) definition.name = reinterpret_cast<const char*>(name);
            definition.type = sqlite3_column_int(statement, 2);
            definitions[hash] = definition;
        }
    }
    sqlite3_finalize(statement);
    return definitions;
}

std::map<uint32_t, StatDefinition> loadDefinitionsByGroups(const std::vector<int32_t>& groups) {
    std::map<uint32_t, StatDefinition> definitions;
    sqlite3* db = runtime::db();
    if (!db || groups.empty()) return definitions;

    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db,
                           "SELECT hash, name, type FROM stat_lookup WHERE grp = ?1 AND is_profile_stat = 1",
                           -1, &statement, nullptr) != SQLITE_OK) {
        return definitions;
    }
    for (int32_t group : groups) {
        sqlite3_reset(statement);
        sqlite3_bind_int(statement, 1, group);
        while (sqlite3_step(statement) == SQLITE_ROW) {
            const std::string hashText = sqlite3_column_text(statement, 0)
                                             ? reinterpret_cast<const char*>(sqlite3_column_text(statement, 0))
                                             : "";
            if (hashText.empty()) continue;
            StatDefinition definition;
            const unsigned char* name = sqlite3_column_text(statement, 1);
            if (name) definition.name = reinterpret_cast<const char*>(name);
            definition.type = sqlite3_column_int(statement, 2);
            definitions[static_cast<uint32_t>(std::strtoull(hashText.c_str(), nullptr, 10))] = definition;
        }
    }
    sqlite3_finalize(statement);
    return definitions;
}

} // namespace

void handleReadStatsByGamer2(const RequestContext& context, Response& response) {
    const std::string platform = context.session.platform.empty() ? std::string("PS4") : context.session.platform;
    const auto handlesField = context.form.fields.find("gamerHandles");
    const auto statIdsField = context.form.fields.find("statIds");
    if (handlesField == context.form.fields.end() || statIdsField == context.form.fields.end()) {
        lso::responders::sendText(400, "Missing parameters", response);
        return;
    }

    std::vector<uint32_t> wantedStats;
    try {
        wantedStats = lso::statscodec::parseStatsIds(statIdsField->second);
    } catch (...) {
        lso::responders::sendText(400, "Invalid statIds", response);
        return;
    }

    // PS4 gamer handles look like "NP 2 <accountId>" (comma-separated).
    std::vector<std::string> handles;
    {
        std::string csv = handlesField->second;
        std::size_t position = 0;
        while (position <= csv.size()) {
            std::size_t comma = csv.find(',', position);
            if (comma == std::string::npos) comma = csv.size();
            std::string handle = csv.substr(position, comma - position);
            position = comma + 1;
            while (!handle.empty() && handle.front() == ' ') handle.erase(handle.begin());
            while (!handle.empty() && handle.back() == ' ') handle.pop_back();
            if (!handle.empty()) handles.push_back(handle);
        }
    }

    const auto definitions = loadDefinitionsByHashes(wantedStats);
    Node results = Node::element("Results").arrayStyled();
    // count is set after the loop, reflecting only the gamers that resolved.

    std::size_t emitted = 0;
    for (const std::string& handle : handles) {
        // "NP 2 <accountId>" -> accountId; the caller echo keeps "NP 2 " prefix.
        std::string accountId = handle;
        const std::size_t space = handle.find("NP 2 ");
        if (space != std::string::npos) accountId = handle.substr(5);

        sqlite3* db = runtime::db();
        std::string rockstarId;
        {
            sqlite3_stmt* statement = nullptr;
            if (sqlite3_prepare_v2(db, "SELECT rockstar_id FROM users WHERE blue_sphere_account_id = ?1", -1,
                                   &statement, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(statement, 1, accountId.c_str(), -1, SQLITE_TRANSIENT);
                if (sqlite3_step(statement) == SQLITE_ROW) {
                    rockstarId = std::to_string(sqlite3_column_int64(statement, 0));
                }
                sqlite3_finalize(statement);
            }
        }
        if (rockstarId.empty()) continue;

        const auto existing = loadUserStats(platform, rockstarId);
        std::vector<lso::statscodec::StatEntry> statResults;
        for (uint32_t statId : wantedStats) {
            lso::statscodec::StatEntry entry;
            entry.statId = statId;
            auto found = existing.find(statId);
            if (found != existing.end()) {
                entry = found->second;
            } else {
                auto definition = definitions.find(statId);
                const int expected = definition != definitions.end()
                                         ? lso::statscodec::expectedProfileStatType(definition->second.type)
                                         : -1;
                entry.type = expected >= 0 ? expected : lso::statscodec::kTypeInt32;
            }
            statResults.push_back(entry);
        }
        const std::string statsBase64 = lso::statscodec::writeStatsOnlyValuesBase64(statResults);
        if (statsBase64.empty()) continue;

        // Reference shape: the base64 payload is the INLINE TEXT of the r
        // element ({ r: [ {_attr}, gamer.stats ] } in npm-xml terms) — not a
        // nested <stats> child.
        Node r = Node::element("r");
        r.attr("gh", "NP 2 " + accountId);
        r.text(statsBase64);
        results.addChild(std::move(r));
        ++emitted;
    }
    results.attr("count", emitted);

    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "ReadStatsResponse");
    responseNode.addChild(Node::element("Status").text(static_cast<std::int64_t>(1)));
    responseNode.addChild(std::move(results));

    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleReadStatsByGroups(const RequestContext& context, Response& response) {
    // The reference resolves the caller via findFirstOrThrow(SessionTicket)
    // and fails with 401 before anything else when the ticket is unknown.
    if (context.session.userId.empty()) {
        lso::responders::sendText(401, "Unauthorized", response);
        return;
    }
    const std::string platform = context.session.platform.empty() ? std::string("PS4") : context.session.platform;
    const auto groupsField = context.form.fields.find("groupIds");
    if (groupsField == context.form.fields.end()) {
        lso::responders::sendText(400, "Missing groupIds", response);
        return;
    }

    std::vector<int32_t> groupIds;
    try {
        groupIds = lso::statscodec::parseGroupIds(groupsField->second);
    } catch (...) {
        lso::responders::sendText(400, "Invalid groupIds", response);
        return;
    }

    const auto definitions = loadDefinitionsByGroups(groupIds);
    const auto existing = loadUserStats(platform, context.session.rockstarId);

    std::vector<lso::statscodec::StatEntry> requested;
    const int64_t now = static_cast<int64_t>(time(nullptr));
    for (const auto& pair : definitions) {
        lso::statscodec::StatEntry entry;
        entry.statId = pair.first;
        auto found = existing.find(pair.first);
        if (found != existing.end()) {
            entry = found->second;
        } else {
            const int expected = lso::statscodec::expectedProfileStatType(pair.second.type);
            entry.type = expected >= 0 ? expected : lso::statscodec::kTypeInt32;
        }
        // _SaveMpTimestamp_0 gets the current POSIX time like the reference.
        if (pair.first == 1314069208u && entry.type == lso::statscodec::kTypeInt64) {
            entry.intValue = now;
        }
        requested.push_back(entry);
    }

    const std::string valuesBase64 = lso::statscodec::writeStatsBase64(requested);

    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "ReadStatsByGroupsResponse");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("Values").text(valuesBase64));

    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleWriteStats(const RequestContext& context, Response& response) {
    if (context.session.userId.empty()) {
        lso::responders::sendText(401, "Unauthorized", response);
        return;
    }
    const std::string platform = context.session.platform.empty() ? std::string("PS4") : context.session.platform;

    const lso::RawDataFields raw = lso::extractRawData(context.originalBody);
    if (!raw.hasBinaryData || raw.dataBytes.empty()) {
        lso::responders::sendText(400, "Missing stats payload", response);
        return;
    }

    std::vector<uint8_t> inflated;
    std::vector<lso::statscodec::StatEntry> incoming;
    try {
        inflated = lso::statscodec::decompressStats(raw.dataBytes);
        incoming = lso::statscodec::parsePackedStats(inflated);
    } catch (...) {
        lso::responders::sendText(400, "Invalid stats payload", response);
        return;
    }

    // Validate against the registry: unknown stats are dropped (reject policy
    // keeps the stored blob consistent with known definitions).
    std::vector<uint32_t> incomingIds;
    incomingIds.reserve(incoming.size());
    for (const lso::statscodec::StatEntry& entry : incoming) incomingIds.push_back(entry.statId);
    const auto definitions = loadDefinitionsByHashes(incomingIds);

    auto existing = loadUserStats(platform, context.session.rockstarId);
    std::size_t accepted = 0;
    for (lso::statscodec::StatEntry& entry : incoming) {
        if (definitions.find(entry.statId) == definitions.end()) continue; // unknown -> reject
        existing[entry.statId] = entry;
        ++accepted;
    }

    std::vector<lso::statscodec::StatEntry> merged;
    merged.reserve(existing.size());
    for (const auto& pair : existing) merged.push_back(pair.second);
    const std::string statsBase64 = lso::statscodec::writeStatsBase64(merged);
    const bool stored = writeStatsFile(statsFilePath(platform, context.session.rockstarId), statsBase64);

    if (!stored) {
        lso::responders::sendText(500, "Internal Server Error", response);
        return;
    }

    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "WriteStatsResponse");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("NumWritten").text(static_cast<std::int64_t>(accepted)));
    responseNode.addChild(Node::element("SecsUntilNextWrite").text(static_cast<std::int64_t>(90)));
    responseNode.addChild(Node::element("MaxSubmissionBinarySize").text(static_cast<std::int64_t>(8192)));

    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleResetStats(const RequestContext& context, Response& response) {
    // Gated off by default in the reference; keep the same behavior.
    lso::responders::sendText(403, "Reset stats are disabled", response);
}

} // namespace lso::profilestats
