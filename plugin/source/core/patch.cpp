#include "lso/patch.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

#include "lso/hex.hpp"

namespace lso {

std::size_t replaceString(
    uint8_t* data,
    std::size_t size,
    const std::string& find,
    const std::string& replace
) {
    if (!data || find.empty() || replace.size() > find.size() || find.size() > size) {
        return 0;
    }

    std::size_t replacements = 0;
    for (std::size_t offset = 0; offset + find.size() <= size; ++offset) {
        if (std::memcmp(data + offset, find.data(), find.size()) != 0) continue;

        std::memcpy(data + offset, replace.data(), replace.size());
        std::memset(data + offset + replace.size(), 0, find.size() - replace.size());
        replacements += 1;
        offset += find.size() - 1;
    }

    return replacements;
}

std::size_t replaceStringShrink(
    uint8_t* data,
    std::size_t size,
    const std::string& find,
    const std::string& replace
) {
    if (!data || find.empty() || replace.size() > find.size() || find.size() > size) {
        return 0;
    }

    // How far past a match to look for the string terminator. Game literals
    // (hosts, URLs) are far shorter than this; the cap only bounds the scan
    // when the match is binary data rather than a string.
    constexpr std::size_t kMaxStringScan = 4096;

    std::size_t replacements = 0;
    std::size_t offset = 0;
    while (offset + find.size() <= size) {
        if (std::memcmp(data + offset, find.data(), find.size()) != 0) {
            ++offset;
            continue;
        }
        const std::size_t matchEnd = offset + find.size();

        // Find the terminator of the containing string (the match itself
        // cannot cross it: `find` contains no NUL).
        const std::size_t scanEnd = std::min(size, matchEnd + kMaxStringScan);
        std::size_t terminator = matchEnd;
        while (terminator < scanEnd && data[terminator] != 0) ++terminator;

        std::memcpy(data + offset, replace.data(), replace.size());
        if (terminator < scanEnd) {
            // Compact the string: slide the tail (terminator included)
            // left over the removed bytes so the suffix — URL path, query,
            // port — stays part of the same C string.
            const std::size_t delta = find.size() - replace.size();
            if (delta != 0) {
                std::memmove(data + offset + replace.size(), data + matchEnd,
                             (terminator - matchEnd) + 1);
            }
            replacements += 1;
            offset += replace.size();
        } else {
            // No terminator nearby: this is binary data, not a string —
            // keep replaceString's zero-pad semantics.
            std::memset(data + offset + replace.size(), 0, find.size() - replace.size());
            replacements += 1;
            offset = matchEnd;
        }
    }

    return replacements;
}

namespace {

bool equalsIgnoreCase(const char* a, const char* b, std::size_t length) {
    for (std::size_t i = 0; i < length; ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

bool endsWithIgnoreCase(const std::string& value, const char* suffix) {
    const std::size_t suffixLength = std::strlen(suffix);
    if (value.size() < suffixLength) return false;
    return equalsIgnoreCase(value.data() + value.size() - suffixLength, suffix, suffixLength);
}

} // namespace

bool rewriteRosUrl(const char* url, int serverPort, std::string& out) {
    if (!url || url[0] == '\0') return false;
    const std::string text(url);
    const std::size_t schemeEnd = text.find("://");
    if (schemeEnd == std::string::npos || schemeEnd == 0) return false;

    const bool isHttps = schemeEnd == 5 && equalsIgnoreCase(text.data(), "https", 5);
    const bool isHttp = schemeEnd == 4 && equalsIgnoreCase(text.data(), "http", 4);
    if (!isHttps && !isHttp) return false;

    const std::size_t authorityStart = schemeEnd + 3;
    std::size_t authorityEnd = text.find_first_of("/?#", authorityStart);
    if (authorityEnd == std::string::npos) authorityEnd = text.size();

    // Skip userinfo ("user@") when present; the host follows it.
    std::size_t hostStart = authorityStart;
    const std::size_t at = text.rfind('@', authorityEnd);
    if (at != std::string::npos && at >= authorityStart) hostStart = at + 1;

    std::string host = text.substr(hostStart, authorityEnd - hostStart);
    const std::size_t colon = host.rfind(':');
    if (colon != std::string::npos) host = host.substr(0, colon);

    const bool isRockstar = endsWithIgnoreCase(host, "rockstargames.com");
    const bool isLoopback = host == "127.0.0.1" || host == "localhost";
    if (!isRockstar && !isLoopback) return false;

    std::string rewritten = "http://";
    if (hostStart > authorityStart) {
        rewritten += text.substr(authorityStart, hostStart - authorityStart); // userinfo@
    }
    rewritten += "127.0.0.1";
    if (serverPort != 80 && serverPort > 0) {
        rewritten += ":";
        rewritten += std::to_string(serverPort);
    }
    rewritten += text.substr(authorityEnd);

    if (rewritten == text) return false;
    out = rewritten;
    return true;
}

bool redirectSockaddrIn(uint8_t* address, std::size_t length, uint16_t localPort) {
    // BSD sockaddr_in layout (PS4/ORBIS OrbisNetSockaddr):
    // [0]=len [1]=family [2..3]=port (big-endian) [4..7]=address.
    constexpr uint8_t kAfInet = 2; // ORBIS_NET_AF_INET
    if (!address || length < 8 || address[1] != kAfInet) return false;

    const unsigned port = (static_cast<unsigned>(address[2]) << 8) | address[3];
    if (port != 80 && port != 443) return false;

    const bool alreadyLocal = address[4] == 127 && address[5] == 0 &&
                              address[6] == 0 && address[7] == 1 &&
                              port == localPort;
    if (alreadyLocal) return false;

    address[2] = static_cast<uint8_t>((localPort >> 8) & 0xFF);
    address[3] = static_cast<uint8_t>(localPort & 0xFF);
    address[4] = 127;
    address[5] = 0;
    address[6] = 0;
    address[7] = 1;
    return true;
}

bool applyHexPatch(
    uint8_t* data,
    std::size_t size,
    const std::string& findHex,
    const std::string& replaceHex
) {
    if (!data) return false;

    const std::vector<uint8_t> find = hexToBytes(findHex);
    const std::vector<uint8_t> replace = hexToBytes(replaceHex);
    if (find.empty() || find.size() != replace.size() || find.size() > size) return false;

    for (std::size_t offset = 0; offset + find.size() <= size; ++offset) {
        if (std::memcmp(data + offset, find.data(), find.size()) != 0) continue;
        std::memcpy(data + offset, replace.data(), replace.size());
        return true;
    }

    return false;
}

} // namespace lso
