#pragma once

#include "lso/httpserver.hpp"
#include "lso/middleware.hpp"

namespace lso::router {

// Installs the full ROS route table into the given HTTP server (port of the
// app.use / app.get / app.post mounts in the reference main.js). The handler
// passed to the server is a single function that dispatches through this table.
lso::http::Handler routeHandler();

// Routes that need the RC4 envelope are marked here; static cloud paths and
// health endpoints are plain HTTP.
bool isEncryptedRoute(const std::string& method, const std::string& path);

} // namespace lso::router
