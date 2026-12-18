#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace lso {

// Standard base64 (alphabet with '+'/'/', '=' padding), matching Node's
// Buffer.from(..., 'base64') / buffer.toString('base64').
std::string base64Encode(const uint8_t* data, std::size_t size);
std::vector<uint8_t> base64Decode(const std::string& text);

// URL-safe base64 without padding, matching Node's 'base64url' encoding used
// for generated auth tokens.
std::string base64UrlEncode(const uint8_t* data, std::size_t size);
std::vector<uint8_t> base64UrlDecode(const std::string& text);

inline std::string base64Encode(const std::vector<uint8_t>& data) {
    return base64Encode(data.data(), data.size());
}

} // namespace lso
