#include "lso/saves.hpp"

#include "lso/paths.hpp"
#include "lso/responders.hpp"
#include "lso/runtime.hpp"
#include "lso/sha256.hpp"

#include <sqlite3.h>

#if defined(__ORBIS__)
#include <orbis/libkernel.h>
#elif defined(_WIN32)
#include <direct.h>
#else
#include <sys/stat.h>
#endif

#include <cstdio>
#include <ctime>

namespace lso::saves {

namespace {

using lso::http::Response;
using middleware::RequestContext;

constexpr std::size_t kMaxSaveBytes = 16 * 1024 * 1024;

std::string platformPrefix(const std::string& platform) {
    if (platform == "PS3") return "ps3";
    if (platform == "PS4") return "ps4";
    if (platform == "PS5") return "ps5";
    if (platform == "XBOX360") return "xbox360";
    if (platform == "XBOXONE") return "xboxone";
    if (platform == "PCROS") return "pc";
    return "ps4";
}

bool assertSafeFileName(const std::string& fileName, std::string& out) {
    // basename must match [A-Za-z0-9._-]{1,160}
    if (fileName.empty() || fileName.size() > 160) return false;
    if (fileName.find('/') != std::string::npos || fileName.find('\\') != std::string::npos) return false;
    if (fileName == "." || fileName == "..") return false;
    for (char character : fileName) {
        const bool ok = (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
                        (character >= '0' && character <= '9') || character == '.' || character == '_' ||
                        character == '-';
        if (!ok) return false;
    }
    out = fileName;
    return true;
}

void ensureParentDirs(const std::string& path) {
    const std::size_t lastSlash = path.find_last_of('/');
    if (lastSlash == std::string::npos) return;
    const std::string dir = path.substr(0, lastSlash);
    for (std::size_t index = 1; index <= dir.size(); ++index) {
        if (dir[index] == '/' || index == dir.size()) {
#if defined(__ORBIS__)
            sceKernelMkdir(dir.substr(0, index).c_str(), 0777);
#elif defined(_WIN32)
            _mkdir(dir.substr(0, index).c_str());
#else
            mkdir(dir.substr(0, index).c_str(), 0777);
#endif
        }
    }
}

bool writeBlobFile(const std::string& path, const std::vector<uint8_t>& bytes) {
    ensureParentDirs(path);
    FILE* file = fopen(path.c_str(), "wb");
    if (!file) return false;
    const bool ok = fwrite(bytes.data(), 1, bytes.size(), file) == bytes.size();
    fclose(file);
    return ok;
}

std::vector<uint8_t> readBlobFile(const std::string& path) {
    FILE* file = fopen(path.c_str(), "rb");
    if (!file) return {};
    std::vector<uint8_t> contents;
    char buffer[65536];
    std::size_t read = 0;
    while ((read = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        contents.insert(contents.end(), buffer, buffer + read);
    }
    fclose(file);
    return contents;
}

} // namespace

void handleSaveUpload(const RequestContext& context, Response& response) {
    const auto statusXml = [](int status) {
        return "<?xml version=\"1.0\" encoding=\"utf-8\"?> <Response ms=\"0\"> <Status>" +
               std::to_string(status) + "<Status> </Response>";
    };

    if (context.session.userId.empty() || context.form.parts.empty()) {
        lso::responders::sendText(500, statusXml(0), response);
        return;
    }

    const auto& part = context.form.parts[0];
    const auto disposition = part.headers.find("filename");
    if (disposition == part.headers.end() || part.body.empty()) {
        lso::responders::sendText(400, statusXml(0), response);
        return;
    }

    std::string safeName;
    if (!assertSafeFileName(disposition->second, safeName) || part.body.size() > kMaxSaveBytes) {
        lso::responders::sendText(400, statusXml(0), response);
        return;
    }

    const std::string platform = context.session.platform.empty() ? std::string("PS4") : context.session.platform;
    const std::string buildVersion = context.session.gameVersion.empty()
                                         ? runtime::config().gameBuildDefault
                                         : context.session.gameVersion;
    const std::string sha = lso::sha256Hex(std::string(part.body.begin(), part.body.end()));

    sqlite3* db = runtime::db();
    int64_t nextVersion = 1;
    {
        sqlite3_stmt* statement = nullptr;
        const char* sql =
            "SELECT COALESCE(MAX(version), 0) FROM save_blobs WHERE user_id = ?1 AND platform = ?2 AND file_name = ?3";
        if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(statement, 1, context.session.userId.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(statement, 2, platform.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(statement, 3, safeName.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(statement) == SQLITE_ROW) {
                nextVersion = sqlite3_column_int64(statement, 0) + 1;
            }
            sqlite3_finalize(statement);
        }
    }

    const std::string objectKey = platformPrefix(platform) + "/saveFiles/" + context.session.rockstarId +
                                  "/v" + std::to_string(nextVersion) + "-" + sha.substr(0, 16) + "-" + safeName;
    const std::string blobPath = paths::savesDir() + "/" + objectKey;
    if (!writeBlobFile(blobPath, part.body)) {
        lso::responders::sendText(500, statusXml(0), response);
        return;
    }

    const int64_t now = static_cast<int64_t>(time(nullptr));
    sqlite3_exec(db, "BEGIN", nullptr, nullptr, nullptr);
    bool ok = true;
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db,
                           "UPDATE save_blobs SET current = 0 WHERE user_id = ?1 AND platform = ?2 AND file_name = ?3",
                           -1, &statement, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(statement, 1, context.session.userId.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 2, platform.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 3, safeName.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(statement);
        sqlite3_finalize(statement);
    } else {
        ok = false;
    }
    if (ok && sqlite3_prepare_v2(db,
                                 "INSERT INTO save_blobs(id, user_id, platform, build_version, file_name, version, "
                                 "object_key, sha256, size, current, created_at) "
                                 "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,1,?10)",
                                 -1, &statement, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(statement, 1, ("sv-" + context.session.userId + "-" + std::to_string(now) + "-" + safeName).c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 2, context.session.userId.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 3, platform.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 4, buildVersion.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 5, safeName.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(statement, 6, nextVersion);
        sqlite3_bind_text(statement, 7, objectKey.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 8, sha.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(statement, 9, static_cast<int64_t>(part.body.size()));
        sqlite3_bind_int64(statement, 10, now);
        ok = sqlite3_step(statement) == SQLITE_DONE;
        sqlite3_finalize(statement);
    } else {
        ok = false;
    }
    if (ok) {
        sqlite3_exec(db, "COMMIT", nullptr, nullptr, nullptr);
    } else {
        sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
    }

    lso::responders::sendText(ok ? 200 : 500, statusXml(ok ? 1 : 0), response);
}

void handleSaveDownload(const RequestContext& context, Response& response, const std::string& fileName) {
    std::string safeName;
    if (context.session.userId.empty() || !assertSafeFileName(fileName, safeName)) {
        response.status = 404;
        response.headers["Content-Type"] = "application/octet-stream";
        lso::responders::sendXml(404, lso::responders::errorXml(0, "DoesNotExist", ""), response);
        return;
    }

    const std::string platform = context.session.platform.empty() ? std::string("PS4") : context.session.platform;
    sqlite3* db = runtime::db();
    std::string objectKey;
    {
        sqlite3_stmt* statement = nullptr;
        const char* sql =
            "SELECT object_key FROM save_blobs WHERE user_id = ?1 AND platform = ?2 AND file_name = ?3 "
            "AND current = 1 ORDER BY version DESC LIMIT 1";
        if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(statement, 1, context.session.userId.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(statement, 2, platform.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(statement, 3, safeName.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(statement) == SQLITE_ROW) {
                const unsigned char* text = sqlite3_column_text(statement, 0);
                if (text) objectKey = reinterpret_cast<const char*>(text);
            }
            sqlite3_finalize(statement);
        }
    }
    // Legacy key fallback when no versioned blob exists.
    const std::string legacyKey = platformPrefix(platform) + "/saveFiles/" + context.session.rockstarId + "/" + safeName;
    if (objectKey.empty()) objectKey = legacyKey;

    const std::vector<uint8_t> blob = readBlobFile(paths::savesDir() + "/" + objectKey);
    if (blob.empty()) {
        response.status = 404;
        lso::responders::sendXml(404, lso::responders::errorXml(0, "DoesNotExist", ""), response);
        return;
    }
    response.status = 200;
    response.headers["Content-Type"] = "application/octet-stream";
    response.headers["Cache-Control"] = "private, max-age=0";
    response.body = blob;
}

void handleProfileImageUpload(const RequestContext& context, Response& response) {
    // Reference route: /cloud/11/cloudservices/members/np/<scId>/share/gta5/mpchars
    // — multipart part 0 stored as saveFiles/<scId>/<filename>, answered with
    // the Status-1 XML regardless of storage backend.
    if (context.session.userId.empty() || context.form.parts.empty()) {
        lso::responders::sendText(500,
            "<?xml version=\"1.0\" encoding=\"utf-8\"?> <Response ms=\"0\"> <Status>0<Status> </Response>",
            response);
        return;
    }
    const auto& part = context.form.parts[0];
    const auto disposition = part.headers.find("filename");
    std::string safeName;
    if (disposition == part.headers.end() || !assertSafeFileName(disposition->second, safeName) ||
        part.body.empty() || part.body.size() > kMaxSaveBytes) {
        lso::responders::sendText(500,
            "<?xml version=\"1.0\" encoding=\"utf-8\"?> <Response ms=\"0\"> <Status>0<Status> </Response>",
            response);
        return;
    }

    const std::string platform = context.session.platform.empty() ? std::string("PS4") : context.session.platform;
    const std::string objectKey = platformPrefix(platform) + "/saveFiles/" + context.session.rockstarId + "/" + safeName;
    if (!writeBlobFile(paths::savesDir() + "/" + objectKey, part.body)) {
        lso::responders::sendText(500,
            "<?xml version=\"1.0\" encoding=\"utf-8\"?> <Response ms=\"0\"> <Status>0<Status> </Response>",
            response);
        return;
    }
    lso::responders::sendText(200,
        "<?xml version=\"1.0\" encoding=\"utf-8\"?> <Response ms=\"0\"> <Status>1<Status> </Response>",
        response);
}

} // namespace lso::saves
