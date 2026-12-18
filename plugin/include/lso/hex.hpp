#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace lso {

std::vector<uint8_t> hexToBytes(const std::string& text);
std::string bytesToHex(const uint8_t* data, std::size_t size);

} // namespace lso
