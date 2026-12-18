#include "lso/useragent.hpp"

#include "lso/b64.hpp"

#include <cctype>

namespace lso {

namespace {

constexpr std::size_t kRandomPrefixLen = 4;

std::string toUpperAscii(const std::string& value) {
    std::string result = value;
    for (char& character : result) {
        character = static_cast<char>(std::toupper(static_cast<unsigned char>(character)));
    }
    return result;
}

} // namespace

bool decodeRosUserAgent(const std::string& header, UserAgentInfo& out) {
    const std::string prefix = "ros ";
    if (header.size() < prefix.size()) return false;

    std::string lower;
    lower.reserve(prefix.size());
    for (std::size_t index = 0; index < prefix.size(); ++index) {
        lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(header[index]))));
    }
    if (lower != prefix) return false;

    std::string payload = header.substr(prefix.size());
    while (!payload.empty() && (payload.back() == ' ' || payload.back() == '\t')) {
        payload.pop_back();
    }

    std::vector<uint8_t> decoded = base64Decode(payload);
    if (decoded.size() <= kRandomPrefixLen) return false;

    // Deobfuscate by XORing with the random prefix bytes.
    for (std::size_t index = kRandomPrefixLen; index < decoded.size(); ++index) {
        decoded[index] ^= decoded[index % kRandomPrefixLen];
    }

    const std::string kvp(reinterpret_cast<const char*>(decoded.data() + kRandomPrefixLen),
                          decoded.size() - kRandomPrefixLen);

    UserAgentInfo info;
    std::size_t position = 0;
    while (position <= kvp.size()) {
        std::size_t comma = kvp.find(',', position);
        if (comma == std::string::npos) comma = kvp.size();
        const std::string pair = kvp.substr(position, comma - position);
        position = comma + 1;
        if (pair.empty()) continue;

        const std::size_t equals = pair.find('=');
        if (equals == std::string::npos) continue;
        const std::string key = pair.substr(0, equals);
        const std::string value = pair.substr(equals + 1);

        // The reference parses exactly these short keys; unknown keys warn.
        if (key == "e") info.encryption = std::atoi(value.c_str());
        else if (key == "t") info.titleName = value;
        else if (key == "p") info.platformName = value;
        else if (key == "v") info.version = std::atoi(value.c_str());
        else if (key == "s") info.sessionId = std::strtoull(value.c_str(), nullptr, 10);
        else if (key == "a") info.accountId = std::strtoull(value.c_str(), nullptr, 10);
    }

    out = info;
    return true;
}

std::string userAgentPlatformUpper(const UserAgentInfo& info) {
    return toUpperAscii(info.platformName);
}

} // namespace lso
