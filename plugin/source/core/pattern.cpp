#include "lso/pattern.hpp"

#include <cctype>
#include <stdexcept>

namespace lso {

namespace {

int nibble(char value, bool wildcard) {
    if (value == '?') return -1;
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    if (wildcard) return -1;
    return -2;
}

bool isTokenSeparator(char value) {
    return value == ' ' || value == '\t' || value == '\r' || value == '\n';
}

} // namespace

Pattern parsePattern(const std::string& text) {
    Pattern pattern;
    // Whitespace-tokenized without std::istringstream (stream/locale
    // machinery stays out of the ORBIS boot path); same semantics as
    // operator>> over the string.
    std::size_t cursor = 0;
    const std::size_t size = text.size();
    while (cursor < size && isTokenSeparator(text[cursor])) ++cursor;
    while (cursor < size) {
        const std::size_t start = cursor;
        while (cursor < size && !isTokenSeparator(text[cursor])) ++cursor;
        const std::string token = text.substr(start, cursor - start);
        while (cursor < size && isTokenSeparator(text[cursor])) ++cursor;

        if (token == "?" || token == "??") {
            pattern.push_back({0, 0});
            continue;
        }

        if (token.size() != 2) {
            throw std::invalid_argument("pattern token must be two characters or '?'");
        }

        const int high = nibble(token[0], true);
        const int low = nibble(token[1], true);
        if (high == -2 || low == -2) {
            throw std::invalid_argument("pattern contains an invalid hexadecimal digit");
        }

        PatternByte byte{};
        byte.value = static_cast<uint8_t>(((high < 0 ? 0 : high) << 4) | (low < 0 ? 0 : low));
        byte.mask = static_cast<uint8_t>((high < 0 ? 0 : 0xF0) | (low < 0 ? 0 : 0x0F));
        pattern.push_back(byte);
    }

    if (pattern.empty()) {
        throw std::invalid_argument("pattern is empty");
    }

    return pattern;
}

bool patternMatches(const uint8_t* data, std::size_t size, const Pattern& pattern, std::size_t offset) {
    if (offset > size || pattern.size() > size - offset) return false;

    for (std::size_t index = 0; index < pattern.size(); ++index) {
        if ((data[offset + index] & pattern[index].mask) != pattern[index].value) {
            return false;
        }
    }

    return true;
}

std::size_t findPattern(const uint8_t* data, std::size_t size, const Pattern& pattern, std::size_t start) {
    if (pattern.empty() || size < pattern.size() || start > size - pattern.size()) {
        return kNoMatch;
    }

    for (std::size_t offset = start; offset <= size - pattern.size(); ++offset) {
        if (patternMatches(data, size, pattern, offset)) {
            return offset;
        }
    }

    return kNoMatch;
}

std::vector<std::size_t> findAllPatterns(
    const uint8_t* data,
    std::size_t size,
    const Pattern& pattern,
    std::size_t limit
) {
    std::vector<std::size_t> matches;
    std::size_t offset = 0;

    while (matches.size() < limit && offset <= size) {
        const std::size_t found = findPattern(data, size, pattern, offset);
        if (found == kNoMatch) break;
        matches.push_back(found);
        offset = found + 1;
    }

    return matches;
}

} // namespace lso
