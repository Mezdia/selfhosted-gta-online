#pragma once

#include <lso/httpserver.hpp>
#include <lso/middleware.hpp>

namespace lso::cloudfiles {

// Tunables (0x1a098062.json) and the static cloud files (check.json,
// commerceData, manifests, version_num, news). Tunables responses go through
// the encrypted middleware; the static files match the reference mounts.
void handleTunables(const middleware::RequestContext& context, http::Response& response);

// Plain static file responses (not RC4 wrapped).
void serveStaticFile(const std::string& fileName, const std::string& contentType,
                     http::Response& response, int missingStatus = 404);

} // namespace lso::cloudfiles
