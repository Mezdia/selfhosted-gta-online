#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace lso {

struct PatternByte {
    uint8_t value = 0;
    uint8_t mask = 0;
};

using Pattern = std::vector<PatternByte>;

inline constexpr std::size_t kNoMatch = static_cast<std::size_t>(-1);

Pattern parsePattern(const std::string& text);
bool patternMatches(const uint8_t* data, std::size_t size, const Pattern& pattern, std::size_t offset);
std::size_t findPattern(const uint8_t* data, std::size_t size, const Pattern& pattern, std::size_t start = 0);
std::vector<std::size_t> findAllPatterns(
    const uint8_t* data,
    std::size_t size,
    const Pattern& pattern,
    std::size_t limit = 32
);

} // namespace lso
