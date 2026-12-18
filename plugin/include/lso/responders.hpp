#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "lso/httpserver.hpp"

namespace lso::responders {

// Response helpers mirroring the reference responder conventions.

void sendXml(int status, const std::string& xml, http::Response& out);
void sendJson(int status, const std::string& json, http::Response& out);
void sendText(int status, const std::string& text, http::Response& out);

// Port of generateError(): the shared ROS error envelope. status mirrors the
// reference's Status element (0/1), not the HTTP status code.
std::string errorXml(int status, const std::string& errorCode, const std::string& errorMessage);

// XML declaration used by hand-built response strings.
constexpr const char* kXmlDeclaration = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";

} // namespace lso::responders
