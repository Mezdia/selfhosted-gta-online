#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace lso {

// SHA-1 used by the ROS RC4 response codec (block integrity trailer) and for
// historical ticket hashing. Output is the raw 20-byte digest.
std::vector<uint8_t> sha1Digest(const uint8_t* data, std::size_t size);

inline std::vector<uint8_t> sha1Digest(const std::vector<uint8_t>& data) {
    return sha1Digest(data.data(), data.size());
}

std::vector<uint8_t> sha1Digest(const std::string& text);

} // namespace lso
