#pragma once

#include <cstdint>
#include <string>

namespace lso {

// Parsed "ros " user-agent header. Exact port of decodeUserAgent() in the
// reference middleware: base64 payload whose first 4 bytes are a random prefix
// used as an XOR key over the remainder.
struct UserAgentInfo {
    int encryption = 0;
    std::string titleName;
    std::string platformName;
    int version = 0;
    std::uint64_t sessionId = 0;
    std::uint64_t accountId = 0;
};

// Returns false when the header is absent or malformed.
bool decodeRosUserAgent(const std::string& header, UserAgentInfo& out);

// Upper-cased platformName convenience ("PS4", "PCROS", ...).
std::string userAgentPlatformUpper(const UserAgentInfo& info);

} // namespace lso
