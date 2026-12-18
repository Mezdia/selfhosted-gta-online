#pragma once

#include <lso/httpserver.hpp>
#include <lso/middleware.hpp>

namespace lso::authnp {

// Port of the CreateTicketNp3/Np4 ROS handlers: consumes the one-time auth
// code, rotates the session, and returns the ROS ticket XML envelope.
void handleCreateTicketNp3(const middleware::RequestContext& context, http::Response& response);
void handleCreateTicketNp4(const middleware::RequestContext& context, http::Response& response);

// Shared with the legacy PS3/XBL minimal handlers.
std::string normalizeGameVersion(const std::string& raw);

} // namespace lso::authnp
