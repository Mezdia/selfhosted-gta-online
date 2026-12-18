#pragma once

#include <lso/httpserver.hpp>
#include <lso/middleware.hpp>

namespace lso::saves {

// Versioned mpstats save upload (multipart part 0) and download. Blobs live
// under <root>/store/saves/<prefix>/saveFiles/<rockstarId>/ with a SQLite
// current-version pointer, mirroring the reference saveStore.
void handleSaveUpload(const middleware::RequestContext& context, http::Response& response);
void handleSaveDownload(const middleware::RequestContext& context, http::Response& response,
                        const std::string& fileName);

// Profile character image upload (multipart part 0) — reference stored it as
// <prefix>/saveFiles/<scId>/<filename> and answered with the Status-1 XML.
void handleProfileImageUpload(const middleware::RequestContext& context, http::Response& response);

} // namespace lso::saves
