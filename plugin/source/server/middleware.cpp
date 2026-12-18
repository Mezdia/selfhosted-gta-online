#include "lso/middleware.hpp"

#include "lso/b64.hpp"
#include "lso/json_writer.hpp"
#include "lso/paths.hpp"
#include "lso/rc4codec.hpp"
#include "lso/responders.hpp"
#include "lso/runtime.hpp"

#if defined(__ORBIS__)
#include "lso/ps4.hpp"
#endif

#include <sqlite3.h>

#include <cctype>
#include <cstdio>
#include <ctime>

namespace lso::middleware {

namespace {

using lso::http::Request;
using lso::http::Response;
using lso::rc4codec::Bytes;

SessionContext buildSession(const Request& request) {
    SessionContext session;
    session.clientIp = request.clientIp;

    auto header = [&request](const char* name) -> std::string {
        const auto it = request.headers.find(name);
        return it == request.headers.end() ? std::string() : it->second;
    };

    const std::string forwarded = header("x-forwarded-for");
    if (!forwarded.empty()) {
        const std::size_t comma = forwarded.find(',');
        session.forwardedFor = comma == std::string::npos ? forwarded : forwarded.substr(0, comma);
        while (!session.forwardedFor.empty() &&
               (session.forwardedFor.front() == ' ' || session.forwardedFor.front() == '\t')) {
            session.forwardedFor.erase(session.forwardedFor.begin());
        }
    }

    session.hasSessionTicket = !header("ros-sessionticket").empty();
    session.sessionTicket = header("ros-sessionticket");
    session.gameVersion = header("x-lso-build");

    if (lso::decodeRosUserAgent(header("user-agent"), session.userAgent)) {
        session.platform = lso::userAgentPlatformUpper(session.userAgent);
    }

    // Port of processUserSession(): resolve the session and carry the user.
    if (session.hasSessionTicket) {
        const runtime::ResolvedSession resolved = runtime::resolveSession(session.sessionTicket);
        if (resolved.ok) {
            session.sessionKey = resolved.sessionKey;
            session.userId = resolved.userId;
            session.rockstarId = resolved.rockstarId;
            session.nickname = resolved.nickname;
            session.banned = resolved.banned;
            // ActivePlayer upsert for supported platforms (PS4 always qualifies
            // here; the reference list included PS5/X360/PCROS/XONE too).
            if (session.platform == "PS4" || session.platform == "PS5" ||
                session.platform == "XBOX360" || session.platform == "PCROS" ||
                session.platform == "XBOXONE") {
                runtime::touchActivePlayer(session.rockstarId, session.platform);
            }
        } else if (resolved.reason == "revoked" || resolved.reason == "expired" ||
                   resolved.reason == "mismatch") {
            session.revoked = true;
        }
    }
    return session;
}

Response wrapResponse(const Request& request, const SessionContext& session, const RouteHandler& handler) {
    RequestContext context;
    context.session = session;

    // Routing is case-insensitive and the server preserves wire casing, so a
    // lowercase "post" must still decrypt the body — match the method the same
    // way the router does.
    std::string method = request.method;
    for (char& character : method) {
        character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
    }
    if (method == "post" && !request.body.empty()) {
        const auto contentType = request.headers.find("content-type");
        const std::string type =
            contentType == request.headers.end() ? std::string("application/x-www-form-urlencoded") : contentType->second;
        try {
            context.originalBody = rc4codec::decryptMessage(request.body, context.session.sessionKey, context.session.platform);
            context.form = parseFormData(type, context.originalBody);
        } catch (...) {
            // The reference swallows parse errors and runs the handler with an
            // empty body (next() from the catch block).
            context.form.kind = FormData::Kind::Unsupported;
            context.form.raw = context.originalBody;
        }

        // Diagnostic only: the preamble carries randomKey^xorKey^sessionKey, so
        // with the server-issued session key it would recover the client's
        // stream key. Pre-auth requests use a cached Rockstar session we don't
        // know; the reply must still use the SERVER-issued key (empty until
        // CreateTicketNp3 completes), exactly like the reference.
#if defined(__ORBIS__)
        {
            // Probe the live request against plausible key derivations and dump
            // the raw wire for the first few requests, so the exact scheme can
            // be identified from real traffic instead of guessed.
            static int probeCount = 0;
            if (probeCount < 3) {
                ++probeCount;
                std::string label;
                const int winner = rc4codec::probeRequestKey(request.body, context.session.platform, label);
                lso::ps4::log("probe " + request.path + " winner=" + std::to_string(winner) +
                              " label=" + label + " len=" + std::to_string(request.body.size()));
                std::string hex;
                static const char digits[] = "0123456789abcdef";
                const std::size_t limit = request.body.size() < 400 ? request.body.size() : 400;
                for (std::size_t i = 0; i < limit; ++i) {
                    hex.push_back(digits[request.body[i] >> 4]);
                    hex.push_back(digits[request.body[i] & 0x0F]);
                }
                lso::ps4::log("wirehex " + hex);
            }
        }
#endif
#if defined(__ORBIS__)
        // Decisive diagnostic for handler 400s: if the parsed form has field
        // names, the RC4 key was right; an empty key list means the request
        // decrypted to garbage (unknown session key) or parsed to nothing.
        std::string keys;
        for (const auto& field : context.form.fields) {
            if (!keys.empty()) keys += ",";
            keys += field.first;
        }
        const Bytes recovered = rc4codec::recoverRequestSessionKey(request.body, context.session.platform);
        lso::ps4::log("req " + request.path +
                      " sess=" + (context.session.sessionKey.empty() ? "none" : "set") +
                      " rec=" + std::to_string(recovered.size()) +
                      " ct=" + type +
                      " wire=" + std::to_string(request.body.size()) +
                      " plain=" + std::to_string(context.originalBody.size()) +
                      " kind=" + std::to_string(static_cast<int>(context.form.kind)) +
                      " keys=[" + keys + "]");
#endif
    }

    Response response;
    handler(context, response);

    // Every response on an encrypted route passes through the RC4 response
    // encryptor — including GETs and ticket responses without a session key —
    // matching the reference encryptDecryptMiddleware (res.send is replaced
    // unconditionally).
    if (!response.noEncrypt) {
        const Bytes plaintext(response.body.begin(), response.body.end());
        const Bytes wire = rc4codec::encryptMessage(plaintext, context.session.sessionKey, context.session.platform);
        response.body.assign(wire.begin(), wire.end());
    }
    return response;
}

} // namespace

RequestContext buildPlainContext(const Request& request) {
    RequestContext context;
    context.session = buildSession(request);
    if (!request.body.empty()) {
        context.originalBody = request.body;
        try {
            const auto contentType = request.headers.find("content-type");
            const std::string type = contentType == request.headers.end()
                                         ? std::string("application/x-www-form-urlencoded")
                                         : contentType->second;
            context.form = parseFormData(type, request.body);
        } catch (...) {
            context.form.kind = FormData::Kind::Unsupported;
            context.form.raw = request.body;
        }
    }
    return context;
}

void wrap(const Request& request, Response& response, const RouteHandler& handler) {
    SessionContext session = buildSession(request);

    // Banned users get the same 404 the reference returns.
    if (session.banned) {
        response.status = 404;
        return;
    }
    if (session.revoked) {
        response.status = 401;
        return;
    }

    response = wrapResponse(request, session, handler);
}

void handleHealthz(const Request&, Response& response) {
    handleHealthzDirect(response);
}

void handleHealthzDirect(Response& response) {
    responders::sendJson(200, "{\"status\":\"ok\"}", response);
}

void handleHealthzDeep(const Request&, Response& response) {
    handleHealthzDeepDirect(response);
}

void handleHealthzDeepDirect(Response& response) {
    using namespace lso::json;
    bool database = false;
    bool tunables = false;
    bool storage = false;

    sqlite3* db = runtime::db();
    if (db) {
        sqlite3_stmt* statement = nullptr;
        if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM stat_lookup", -1, &statement, nullptr) == SQLITE_OK &&
            sqlite3_step(statement) == SQLITE_ROW && sqlite3_column_int64(statement, 0) > 0) {
            database = true;
        }
        if (statement) sqlite3_finalize(statement);
    }
    {
        const std::string tunablesFile = paths::staticDir() + "/tunables02192026.bin";
        FILE* file = fopen(tunablesFile.c_str(), "rb");
        if (file) {
            tunables = true;
            fclose(file);
        }
    }
    {
        FILE* file = fopen(paths::savesDir().c_str(), "rb");
        if (file) {
            storage = true;
            fclose(file);
        }
    }

    const bool ok = database && tunables && storage;
    const Value checks = objectFrom({
        {"database", boolFrom(database)},
        {"storage", boolFrom(storage)},
        {"tunables", boolFrom(tunables)},
    });
    const Value body = objectFrom({
        {"status", stringFrom(ok ? "ok" : "degraded")},
        {"checks", checks},
    });
    responders::sendJson(ok ? 200 : 503, write(body), response);
}

} // namespace lso::middleware
