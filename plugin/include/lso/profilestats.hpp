#pragma once

#include <lso/httpserver.hpp>
#include <lso/middleware.hpp>

namespace lso::profilestats {

// ReadStatsByGamer2 / ReadStatsByGroups / WriteStats / ResetStats ports. The
// per-user stats blob is a base64 text file under
// <root>/store/stats/<prefix>/statsStorage/<rockstarId>/profileStats.txt
// (local filesystem instead of S3).
void handleReadStatsByGamer2(const middleware::RequestContext& context, http::Response& response);
void handleReadStatsByGroups(const middleware::RequestContext& context, http::Response& response);
void handleWriteStats(const middleware::RequestContext& context, http::Response& response);
void handleResetStats(const middleware::RequestContext& context, http::Response& response);

} // namespace lso::profilestats
