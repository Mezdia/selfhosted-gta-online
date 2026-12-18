#include "lso/rosops.hpp"

#include "lso/paths.hpp"
#include "lso/responders.hpp"
#include "lso/runtime.hpp"
#include "lso/xmlbuilder.hpp"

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
#include <string>
#include <vector>

namespace lso::ugcops {

namespace {

using namespace lso::xmlb;
using lso::http::Response;
using middleware::RequestContext;

std::string fieldOf(const RequestContext& context, const char* key) {
    const auto it = context.form.fields.find(key);
    return it == context.form.fields.end() ? std::string() : it->second;
}

std::string columnText(sqlite3_stmt* statement, int column) {
    const unsigned char* text = sqlite3_column_text(statement, column);
    return text ? std::string(reinterpret_cast<const char*>(text),
                              static_cast<std::size_t>(sqlite3_column_bytes(statement, column)))
                : std::string();
}

// Shared UGC file reader. Both URL segments are validated before path
// construction — traversal ("..") or separators would escape the UGC dir.
// subdir selects the subtree ("" for missions, "photos" for Snapmatic).
void serveUgcFile(const RequestContext& context, Response& response,
                  const std::string& id, const std::string& fileName, const char* subdir) {
    (void)context;
    const auto safeSegment = [](const std::string& segment) {
        if (segment.empty() || segment.size() > 160) return false;
        if (segment == "." || segment == "..") return false;
        for (char character : segment) {
            const bool ok = (character >= 'A' && character <= 'Z') ||
                            (character >= 'a' && character <= 'z') ||
                            (character >= '0' && character <= '9') ||
                            character == '.' || character == '_' || character == '-';
            if (!ok) return false;
        }
        return true;
    };
    if (!safeSegment(id) || !safeSegment(fileName)) {
        lso::responders::sendJson(404, "{\"error\":\"file is not bundled locally\"}", response);
        return;
    }
    std::string path = paths::ugcDir();
    if (subdir && subdir[0]) path += std::string("/") + subdir;
    path += "/" + id + "/" + fileName;
    FILE* file = fopen(path.c_str(), "rb");
    if (!file) {
        lso::responders::sendJson(404, "{\"error\":\"file is not bundled locally\"}", response);
        return;
    }
    std::vector<uint8_t> contents;
    char buffer[65536];
    std::size_t read = 0;
    while ((read = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        contents.insert(contents.end(), buffer, buffer + read);
    }
    fclose(file);
    response.status = 200;
    response.headers["Content-Type"] = "application/octet-stream";
    response.body = std::move(contents);
}

} // namespace

void handleQueryContent(const RequestContext& context, Response& response) {
    // Port of QueryContent for the seeded rstar/verif missions (the only UGC
    // present on a solo console).
    sqlite3* db = runtime::db();
    Node content = Node::element("Content").arrayStyled();
    int64_t count = 0;

    const std::string categoryFilter = fieldOf(context, "category");
    if (db) {
        sqlite3_stmt* statement = nullptr;
        const char* sql =
            "SELECT content_id, root_content_id, name, description, category, username, created_date, "
            "updated_date, rockstar_id, version, file_version0, is_verified, is_published "
            "FROM ugc WHERE is_published = 1 AND (?1 = '' OR category = ?1) ORDER BY updated_date DESC LIMIT 200";
        if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(statement, 1, categoryFilter.c_str(), -1, SQLITE_TRANSIENT);
            while (sqlite3_step(statement) == SQLITE_ROW) {
                Node record = Node::element("Record").arrayStyled();
                record.addChild(Node::element("ContentId").text(columnText(statement, 0)));
                record.addChild(Node::element("RootContentId").text(columnText(statement, 1)));
                record.addChild(Node::element("Name").text(columnText(statement, 2)));
                record.addChild(Node::element("Description").text(columnText(statement, 3)));
                record.addChild(Node::element("Category").text(columnText(statement, 4)));
                record.addChild(Node::element("Username").text(columnText(statement, 5)));
                record.addChild(Node::element("CreatedDate").text(columnText(statement, 6)));
                record.addChild(Node::element("UpdatedDate").text(columnText(statement, 7)));
                record.addChild(Node::element("RockstarId").text(columnText(statement, 8)));
                record.addChild(Node::element("Version").text(columnText(statement, 9)));
                record.addChild(Node::element("FileVersion").text(columnText(statement, 10)));
                record.addChild(Node::element("IsVerified").text(sqlite3_column_int(statement, 11) ? "true" : "false"));
                content.addChild(std::move(record));
                ++count;
            }
            sqlite3_finalize(statement);
        }
    }

    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "QueryContentResponse");
    responseNode.addChild(Node::element("Status").text("1"));
    Node results = Node::element("Results").arrayStyled();
    results.attr("Count", count);
    results.addChild(std::move(content));
    responseNode.addChild(std::move(results));

    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleGetMissionFile(const RequestContext& context, Response& response,
                          const std::string& missionHash, const std::string& fileName) {
    // Mission payload files live under <root>/store/ugc/<missionHash>/<file>.
    serveUgcFile(context, response, missionHash, fileName, "");
}

void handleGetPhotoFile(const RequestContext& context, Response& response,
                        const std::string& contentId, const std::string& fileName) {
    // Snapmatic uploads are stored under <root>/store/ugc/photos/<id>/<file>
    // (handlePhotoUpload); the GET must read the same subtree or every uploaded
    // photo 404s.
    serveUgcFile(context, response, contentId, fileName, "photos");
}

void handlePhotoUpload(const RequestContext& context, Response& response,
                       const std::string& contentId, const std::string& fileName) {
    // Snapmatic upload: the game POSTs the raw image bytes (up to ~25 MB) and
    // later fetches them back through the gta5photo GET route. Response shape
    // unverified against live captures (reference stored into object storage).
    const auto safeSegment = [](const std::string& segment) {
        if (segment.empty() || segment.size() > 160) return false;
        if (segment == "." || segment == "..") return false;
        for (char character : segment) {
            const bool ok = (character >= 'A' && character <= 'Z') ||
                            (character >= 'a' && character <= 'z') ||
                            (character >= '0' && character <= '9') ||
                            character == '.' || character == '_' || character == '-';
            if (!ok) return false;
        }
        return true;
    };
    if (!safeSegment(contentId) || !safeSegment(fileName) || context.form.raw.empty() ||
        context.form.raw.size() > 25u * 1024u * 1024u) {
        lso::responders::sendText(400, "Invalid photo upload", response);
        return;
    }

    const std::string dir = paths::ugcDir() + "/photos/" + contentId;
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
    const std::string path = dir + "/" + fileName;
    FILE* file = fopen(path.c_str(), "wb");
    if (!file) {
        lso::responders::sendText(500, "Internal Server Error", response);
        return;
    }
    const bool stored = fwrite(context.form.raw.data(), 1, context.form.raw.size(), file) ==
                        context.form.raw.size();
    fclose(file);

    if (!stored) {
        lso::responders::sendText(500, "Internal Server Error", response);
        return;
    }
    lso::responders::sendXml(200,
        "<?xml version=\"1.0\" encoding=\"utf-8\"?> <Response ms=\"0\"> <Status>1<Status> </Response>",
        response);
}

void handleCreateContent(const RequestContext& context, Response& response) {
    // Local creation: metadata only; payload files arrive through the cloud
    // upload path. A stable content id keeps subsequent UpdateContent calls
    // bound to the same row.
    const std::string name = fieldOf(context, "name");
    const std::string description = fieldOf(context, "description");
    const std::string category = fieldOf(context, "category");
    const std::string contentId = "LOCAL-" + runtime::randomTokenBase64Url(12);

    sqlite3* db = runtime::db();
    const int64_t now = static_cast<int64_t>(time(nullptr));
    const std::string dateText = std::to_string(now);
    sqlite3_stmt* statement = nullptr;
    const char* sql =
        "INSERT INTO ugc(content_id, root_content_id, name, description, category, username, created_date, "
        "updated_date, rockstar_id, user_id, version, file_version0, is_verified, is_legacy, is_published) "
        "VALUES(?1, ?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7, ?8, 1, 0, 0, 0, 0)";
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(statement, 1, contentId.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 2, name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 3, description.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 4, category.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 5, context.session.nickname.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 6, dateText.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 7, context.session.rockstarId.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 8, context.session.userId.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(statement);
        sqlite3_finalize(statement);
    }

    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "CreateContentResponse");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("ContentId").text(contentId));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleUpdateContent(const RequestContext& context, Response& response) {
    const std::string contentId = fieldOf(context, "contentId");
    const std::string name = fieldOf(context, "name");
    const std::string description = fieldOf(context, "description");

    sqlite3* db = runtime::db();
    const std::string nowText = std::to_string(static_cast<int64_t>(time(nullptr)));
    sqlite3_stmt* statement = nullptr;
    const char* sql =
        "UPDATE ugc SET name = ?1, description = ?2, updated_date = ?3 WHERE content_id = ?4";
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(statement, 1, name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 2, description.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 3, nowText.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 4, contentId.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(statement);
        sqlite3_finalize(statement);
    }

    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "UpdateContentResponse");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("ContentId").text(contentId));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handlePublish(const RequestContext& context, Response& response) {
    const std::string contentId = fieldOf(context, "contentId");
    sqlite3* db = runtime::db();
    const std::string nowText = std::to_string(static_cast<int64_t>(time(nullptr)));
    sqlite3_stmt* statement = nullptr;
    const char* sql =
        "UPDATE ugc SET is_published = 1, published_date = ?1, updated_date = ?1 WHERE content_id = ?2";
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(statement, 1, nowText.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 2, contentId.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(statement);
        sqlite3_finalize(statement);
    }

    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "PublishResponse");
    responseNode.addChild(Node::element("Status").text("1"));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

void handleSetDeleted(const RequestContext& context, Response& response) {
    const std::string contentId = fieldOf(context, "contentId");
    sqlite3* db = runtime::db();
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, "DELETE FROM ugc WHERE content_id = ?1 AND user_id = ?2", -1,
                           &statement, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(statement, 1, contentId.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 2, context.session.userId.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(statement);
        sqlite3_finalize(statement);
    }
    response.status = 200;
}

void handleCheckText(const RequestContext& context, Response& response) {
    // Reference CheckText: accept text unconditionally.
    Node responseNode = Node::element("Response").arrayStyled();
    responseNode.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    responseNode.attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
    responseNode.attr("xmlns", "CheckTextResponse");
    responseNode.addChild(Node::element("Status").text("1"));
    responseNode.addChild(Node::element("IsClean").text("true"));
    lso::responders::sendXml(200, responseNode.render("", true), response);
}

} // namespace lso::ugcops
