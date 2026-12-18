#pragma once

#include "lso/formdata.hpp"
#include "lso/httpserver.hpp"
#include "lso/useragent.hpp"

namespace lso::middleware {

// Resolved session context carried through to handlers (port of the fields the
// reference stashes on req: SessionKey, Platform, UserAgentInfo, ticket user).
struct SessionContext {
    std::string sessionKey;     // base64, empty when absent
    std::string platform;       // upper-cased platformName
    lso::UserAgentInfo userAgent;
    bool hasSessionTicket = false;
    std::string sessionTicket;
    std::string clientIp;       // remote address of the connection
    std::string forwardedFor;   // x-forwarded-for value when present
    std::string gameVersion;    // x-lso-build request header when present
    // Resolved user identity (filled by the router from the database).
    std::string userId;
    std::string rockstarId;
    std::string nickname;
    bool banned = false;
    bool revoked = false; // session ticket failed validation
};

// Wraps a handler with the ROS encrypt/decrypt middleware: resolves the
// session, decrypts the request body, parses form data, and encrypts the
// response with the session key. GET requests skip body processing.
struct RequestContext {
    SessionContext session;
    FormData form;              // parsed body (POST only)
    std::vector<uint8_t> originalBody; // decrypted raw bytes ('original-data')
};

using RouteHandler = std::function<void(const RequestContext&, lso::http::Response&)>;

// Builds a RequestContext for plain (unencrypted) routes: body parsed without
// the RC4 envelope, session headers carried but not resolved.
RequestContext buildPlainContext(const lso::http::Request& request);

void wrap(const lso::http::Request& request, lso::http::Response& response, const RouteHandler& handler);

// JSON health endpoints (unencrypted); the *Direct variants take a response
// only so plain routes can call them without a session context.
void handleHealthz(const lso::http::Request& request, lso::http::Response& response);
void handleHealthzDeep(const lso::http::Request& request, lso::http::Response& response);
void handleHealthzDirect(lso::http::Response& response);
void handleHealthzDeepDirect(lso::http::Response& response);

} // namespace lso::middleware
