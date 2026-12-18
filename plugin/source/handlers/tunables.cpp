#include "lso/cloudfiles.hpp"

#include "lso/authnp.hpp"
#include "lso/paths.hpp"
#include "lso/responders.hpp"
#include "lso/runtime.hpp"
#include "lso/sha256.hpp"

#include <sqlite3.h>

#include <cstdio>
#include <ctime>
#include <string>
#include <vector>

namespace lso::cloudfiles {

namespace {

std::string readFileBytes(const std::string& path, std::string& outSha) {
    FILE* file = fopen(path.c_str(), "rb");
    if (!file) return "";
    std::string contents;
    char buffer[65536];
    std::size_t read = 0;
    while ((read = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        contents.append(buffer, read);
    }
    fclose(file);
    outSha = lso::sha256Hex(contents);
    return contents;
}

// Port of loadProfileForBuild(): active snapshot row for the platform/build
// with a fallback to the static PS4 file.
std::string loadTunables(const std::string& platform, const std::string& version,
                         std::string& outContentType) {
    sqlite3* db = runtime::db();
    std::string objectKey;
    if (db) {
        sqlite3_stmt* statement = nullptr;
        const char* sql =
            "SELECT object_key FROM tunable_snapshots WHERE platform = ?1 AND build_version = ?2 "
            "AND active = 1 ORDER BY updated_at DESC LIMIT 1";
        if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(statement, 1, platform.c_str(), static_cast<int>(platform.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(statement, 2, version.c_str(), static_cast<int>(version.size()), SQLITE_TRANSIENT);
            if (sqlite3_step(statement) == SQLITE_ROW) {
                const unsigned char* text = sqlite3_column_text(statement, 0);
                if (text) objectKey = reinterpret_cast<const char*>(text);
            }
            sqlite3_finalize(statement);
        }
    }
    if (objectKey.empty()) {
        // PLATFORM_FALLBACKS from the reference.
        objectKey = "tunables02192026.bin";
    }
    // The object key comes from the database; guard against traversal before
    // joining it with the static dir.
    {
        bool objectKeySafe = !objectKey.empty() && objectKey.size() <= 160 &&
                             objectKey.find("..") == std::string::npos &&
                             objectKey.find('/') == std::string::npos &&
                             objectKey.find('\\') == std::string::npos;
        if (!objectKeySafe) {
            objectKey = "tunables02192026.bin";
        }
    }
    outContentType = objectKey.size() > 5 && objectKey.compare(objectKey.size() - 5, 5, ".json") == 0
                         ? std::string("application/json")
                         : std::string("application/octet-stream");
    std::string sha;
    return readFileBytes(paths::staticDir() + "/" + objectKey, sha);
}

} // namespace

void serveStaticFile(const std::string& fileName, const std::string& contentType,
                     http::Response& response, int missingStatus) {
    std::string sha;
    const std::string contents = readFileBytes(paths::staticDir() + "/" + fileName, sha);
    if (contents.empty()) {
        lso::responders::sendJson(missingStatus,
                                  "{\"error\":\"" + fileName + " is not bundled locally\"}", response);
        return;
    }
    response.status = 200;
    response.headers["Content-Type"] = contentType;
    response.body.assign(contents.begin(), contents.end());
}

void handleTunables(const middleware::RequestContext& context, http::Response& response) {
    const std::string platform = context.session.platform.empty() ? std::string("PS4") : context.session.platform;
    const std::string version = lso::authnp::normalizeGameVersion(
        context.session.gameVersion.empty() ? runtime::config().gameBuildDefault
                                            : context.session.gameVersion);
    std::string contentType;
    const std::string tunables = loadTunables(platform, version, contentType);
    if (tunables.empty()) {
        lso::responders::sendJson(500, "{\"error\":\"Failed to load tunables\"}", response);
        return;
    }
    response.status = 200;
    response.headers["Content-Type"] = contentType;
    response.body.assign(tunables.begin(), tunables.end());
}

} // namespace lso::cloudfiles
