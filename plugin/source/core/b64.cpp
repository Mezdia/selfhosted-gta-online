#include "lso/b64.hpp"

#include <stdexcept>

namespace lso {

namespace {

constexpr char kStandardAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr char kUrlAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

int alphabetValue(char value, bool urlAlphabet) {
    if (value >= 'A' && value <= 'Z') return value - 'A';
    if (value >= 'a' && value <= 'z') return value - 'a' + 26;
    if (value >= '0' && value <= '9') return value - '0' + 52;
    if (urlAlphabet) {
        if (value == '-') return 62;
        if (value == '_') return 63;
    } else {
        if (value == '+') return 62;
        if (value == '/') return 63;
    }
    return -1;
}

std::string encodeWithAlphabet(const uint8_t* data, std::size_t size, bool urlAlphabet) {
    const char* alphabet = urlAlphabet ? kUrlAlphabet : kStandardAlphabet;
    std::string result;
    result.reserve(((size + 2) / 3) * 4);

    std::size_t index = 0;
    while (index + 2 < size) {
        const uint32_t chunk = (static_cast<uint32_t>(data[index]) << 16) |
                               (static_cast<uint32_t>(data[index + 1]) << 8) |
                               static_cast<uint32_t>(data[index + 2]);
        result.push_back(alphabet[(chunk >> 18) & 0x3F]);
        result.push_back(alphabet[(chunk >> 12) & 0x3F]);
        result.push_back(alphabet[(chunk >> 6) & 0x3F]);
        result.push_back(alphabet[chunk & 0x3F]);
        index += 3;
    }

    // Tail: 1 or 2 remaining bytes. The URL alphabet omits padding; the
    // standard alphabet pads with '='.
    if (index < size) {
        uint32_t chunk = static_cast<uint32_t>(data[index]) << 16;
        const bool hasSecond = index + 1 < size;
        if (hasSecond) {
            chunk |= static_cast<uint32_t>(data[index + 1]) << 8;
        }
        result.push_back(alphabet[(chunk >> 18) & 0x3F]);
        result.push_back(alphabet[(chunk >> 12) & 0x3F]);
        if (hasSecond) {
            result.push_back(alphabet[(chunk >> 6) & 0x3F]);
        } else if (!urlAlphabet) {
            result.push_back('=');
        }
        if (!urlAlphabet) {
            result.push_back('=');
        }
    }

    return result;
}

std::vector<uint8_t> decodeWithAlphabet(const std::string& text, bool urlAlphabet) {
    std::vector<uint8_t> bytes;
    bytes.reserve((text.size() / 4) * 3);

    uint32_t accumulator = 0;
    int bits = 0;
    for (char value : text) {
        if (value == '=') break;
        if (value == '-' || value == '_') {
            // Node's Buffer 'base64' decoding accepts the URL-safe alphabet
            // too; stay lenient the same way.
            accumulator = (accumulator << 6) | static_cast<uint32_t>(value == '-' ? 62 : 63);
        } else {
            const int decoded = alphabetValue(value, urlAlphabet);
            if (decoded < 0) {
                throw std::invalid_argument("invalid base64 character");
            }
            accumulator = (accumulator << 6) | static_cast<uint32_t>(decoded);
        }
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            bytes.push_back(static_cast<uint8_t>((accumulator >> bits) & 0xFF));
        }
    }

    return bytes;
}

} // namespace

std::string base64Encode(const uint8_t* data, std::size_t size) {
    return encodeWithAlphabet(data, size, false);
}

std::vector<uint8_t> base64Decode(const std::string& text) {
    return decodeWithAlphabet(text, false);
}

std::string base64UrlEncode(const uint8_t* data, std::size_t size) {
    return encodeWithAlphabet(data, size, true);
}

std::vector<uint8_t> base64UrlDecode(const std::string& text) {
    return decodeWithAlphabet(text, true);
}

} // namespace lso
