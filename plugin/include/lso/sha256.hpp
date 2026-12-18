#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace lso {

// SHA-256 used for local auth secret hashing (hashSecret) and content hashing.
std::vector<uint8_t> sha256Digest(const uint8_t* data, std::size_t size);

inline std::vector<uint8_t> sha256Digest(const std::vector<uint8_t>& data) {
    return sha256Digest(data.data(), data.size());
}

std::vector<uint8_t> sha256Digest(const std::string& text);

// Lowercase hex digest, matching Node's crypto.createHash('sha256').digest('hex').
std::string sha256Hex(const uint8_t* data, std::size_t size);
std::string sha256Hex(const std::string& text);

} // namespace lso
