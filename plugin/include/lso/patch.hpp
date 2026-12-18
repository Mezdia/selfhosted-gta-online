#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace lso {

std::size_t replaceString(
    uint8_t* data,
    std::size_t size,
    const std::string& find,
    const std::string& replace
);

// String-aware variant of replaceString for in-place edits of NUL-terminated
// literals in the game module. Zero-padding the tail (replaceString) would
// truncate any string the match sits inside — e.g. the URL
// "https://prod.ros.rockstargames.com/gta5/..." would become the C-string
// "https://127.0.0.1" with the path stranded behind NUL bytes. This variant
// instead finds the containing string's terminator and memmoves the tail
// left by the length delta, preserving the rest of the string. When no
// terminator exists within a bounded scan (binary blob, not a string), it
// falls back to replaceString's zero-pad behaviour. Only shrinking or
// equal-length replacements are performed; longer replacements are skipped.
std::size_t replaceStringShrink(
    uint8_t* data,
    std::size_t size,
    const std::string& find,
    const std::string& replace
);

// Rewrites a fully-built ROS URL for the loopback server: https -> http and
// any *.rockstargames.com host -> 127.0.0.1[:serverPort]. Returns true (with
// `out` set) when the URL changed; false leaves `out` untouched. This is the
// runtime counterpart of the binary string patches above and is what the
// libSceHttp URL hooks call — dynamic URLs built by the game never existed
// as literals patchable at load time.
bool rewriteRosUrl(const char* url, int serverPort, std::string& out);

// Redirects a BSD sockaddr_in (the PS4/ORBIS layout: [0]=len [1]=family
// [2..3]=port big-endian [4..7]=address network-order) whose destination
// port is 80 or 443 to 127.0.0.1:localPort, in place. Returns true when the
// address was rewritten. Catching these destinations at connect time covers
// ROS endpoints reached via hardcoded IPs or resolver paths the DNS hook
// could not intercept. Non-IPv4 families and other ports are left alone.
bool redirectSockaddrIn(uint8_t* address, std::size_t length, uint16_t localPort);

bool applyHexPatch(
    uint8_t* data,
    std::size_t size,
    const std::string& findHex,
    const std::string& replaceHex
);

} // namespace lso
