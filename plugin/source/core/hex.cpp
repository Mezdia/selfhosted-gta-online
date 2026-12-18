#include "lso/hex.hpp"

#include <cctype>
#include <stdexcept>

namespace lso {

namespace {

int hexNibble(char value) {
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

} // namespace

std::vector<uint8_t> hexToBytes(const std::string& text) {
    std::vector<uint8_t> bytes;
    int high = -1;

    for (char value : text) {
        if (std::isspace(static_cast<unsigned char>(value))) continue;

        const int nibble = hexNibble(value);
        if (nibble < 0) {
            throw std::invalid_argument("invalid hexadecimal digit");
        }

        if (high < 0) {
            high = nibble;
        } else {
            bytes.push_back(static_cast<uint8_t>((high << 4) | nibble));
            high = -1;
        }
    }

    if (high >= 0) {
        throw std::invalid_argument("hexadecimal string has an odd number of digits");
    }

    return bytes;
}

std::string bytesToHex(const uint8_t* data, std::size_t size) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(size * 2);

    for (std::size_t index = 0; index < size; ++index) {
        result.push_back(digits[data[index] >> 4]);
        result.push_back(digits[data[index] & 0x0F]);
    }

    return result;
}

} // namespace lso
