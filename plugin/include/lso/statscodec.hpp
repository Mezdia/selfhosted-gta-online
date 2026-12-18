#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace lso::statscodec {

// Exact port of the reference profileStatsUtil.js wire formats.
// Endianness note: the reference reads these buffers through the bytebuffer.js
// library, whose DEFAULT_ENDIAN is BIG_ENDIAN (bytebuffer 5.0.1, line 143) —
// verified against the package source. StatsParser/StatsWriter/PackedStats
// additionally set DataView big-endian explicitly.

// ROS profile stat encodings.
constexpr int kTypeFloat = 3;
constexpr int kTypeInt32 = 4;
constexpr int kTypeInt64 = 0;

struct StatEntry {
    std::uint32_t statId = 0;
    int type = kTypeInt32;
    std::int64_t intValue = 0; // used for int32/int64
    double floatValue = 0.0;   // used for float
};

// getExpectedProfileStatType mapping from stat registry type codes.
int expectedProfileStatType(int statType);

// decompressStats(): raw-deflate inflate of the payload skipping the first
// byte (inflateRawSync(inputBuffer.slice(1))).
std::vector<std::uint8_t> decompressStats(const std::vector<std::uint8_t>& input);

// PackedStatsParser: 3 big-endian int16 counts (int64/int32/float) followed by
// id+value pairs grouped by type.
std::vector<StatEntry> parsePackedStats(const std::vector<std::uint8_t>& buffer);

// StatsParser: base64 of repeating [id:u32 BE][type:i8][value].
std::vector<StatEntry> parseStatsBase64(const std::string& base64Text);

// StatsIdsParser: base64 of repeating [id:u32 BE].
std::vector<std::uint32_t> parseStatsIds(const std::string& base64Text);

// StatsWriter: [id:u32 BE][type:u8][value:BE] per stat, base64 encoded.
std::string writeStatsBase64(const std::vector<StatEntry>& stats);

// StatsWriter.writeStatsOnlyValues: [type:u8][value:BE] per stat, base64.
std::string writeStatsOnlyValuesBase64(const std::vector<StatEntry>& stats);

// Inverse of writeStatsOnlyValuesBase64 (statId is 0 in the result; used to
// verify ReadStatsByGamer2 payloads in tests).
std::vector<StatEntry> parseStatsOnlyValuesBase64(const std::string& base64Text);

// decodeGroupIdsFromBase64: big-endian int32 list.
std::vector<std::int32_t> parseGroupIds(const std::string& base64Text);

} // namespace lso::statscodec
