#pragma once

#include <lso/httpserver.hpp>
#include <lso/middleware.hpp>

#include <string>

namespace lso::localauth {

// Direct (in-process) local auth used by the boot flow and the HTTP endpoints.
// The single-console runtime provisions itself: enroll() creates the console
// identity + credential, login() mints a one-time code that CreateTicketNp3/4
// consumes.

struct AuthResult {
    bool ok = false;
    std::string errorCode;
    std::string credentialToken;
    std::string authCode;
};

// Creates (or reuses) the credential for the console.
AuthResult enroll(const std::string& consoleId, const std::string& gameVersion);

// Validates the credential and mints a one-time auth code.
AuthResult login(const std::string& consoleId, const std::string& credentialToken,
                 const std::string& gameVersion);

// Consumes a one-time auth code during CreateTicketNp3/Np4 and returns the
// bound user id. errorCode set on failure.
AuthResult consumeAuthCode(const std::string& authCode, const std::string& consoleId,
                           const std::string& gameVersion, std::string& outUserId);

// HTTP endpoint handlers (port of the reference /api/v1/auth router, JSON).
void handleEnroll(const middleware::RequestContext& context, http::Response& response);
void handleLogin(const middleware::RequestContext& context, http::Response& response);
void handleVerify(const middleware::RequestContext& context, http::Response& response);

} // namespace lso::localauth
