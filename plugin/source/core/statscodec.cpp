#include "lso/statscodec.hpp"

#include "lso/b64.hpp"

#include <miniz.h>

#include <cstdlib>
#include <cstring>
#include <stdexcept>

namespace lso::statscodec {

namespace {

std::uint32_t readU32(const std::uint8_t* data) {
    return (static_cast<std::uint32_t>(data[0]) << 24) |
           (static_cast<std::uint32_t>(data[1]) << 16) |
           (static_cast<std::uint32_t>(data[2]) << 8) |
           static_cast<std::uint32_t>(data[3]);
}

std::int16_t readI16(const std::uint8_t* data) {
    return static_cast<std::int16_t>((static_cast<std::uint16_t>(data[0]) << 8) | static_cast<std::uint16_t>(data[1]));
}

std::int32_t readI32(const std::uint8_t* data) {
    return static_cast<std::int32_t>(readU32(data));
}

std::int64_t readI64(const std::uint8_t* data) {
    std::uint64_t value = 0;
    for (int index = 0; index < 8; ++index) {
        value = (value << 8) | data[index];
    }
    return static_cast<std::int64_t>(value);
}

float readF32(const std::uint8_t* data) {
    const std::uint32_t bits = readU32(data);
    float value;
    std::memcpy(&value, &bits, sizeof(value));
    return value;
}

void appendU32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>((value >> 24) & 0xFF));
    out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xFF));
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFF));
    out.push_back(static_cast<std::uint8_t>(value & 0xFF));
}

void appendI64(std::vector<std::uint8_t>& out, std::int64_t value) {
    const std::uint64_t bits = static_cast<std::uint64_t>(value);
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<std::uint8_t>((bits >> shift) & 0xFF));
    }
}

void appendF32(std::vector<std::uint8_t>& out, float value) {
    std::uint32_t bits;
    std::memcpy(&bits, &value, sizeof(bits));
    appendU32(out, bits);
}

} // namespace

int expectedProfileStatType(int statType) {
    switch (statType) {
        case 1:  // STAT_TYPE_INT
        case 9:  // TIME
        case 10: // CASH
        case 11: // PERCENT
        case 12: // DEGREES
        case 13: // WEIGHT
        case 14: // MILES
        case 15: // METERS
        case 16: // FEET
        case 17: // SECONDS
        case 18: // CHART
        case 19: // VELOCITY
        case 22: // TEXTLABEL
        case 4:  // BOOLEAN
        case 5:  // UINT8
        case 6:  // UINT16
        case 25: // PROFILE_SETTING
            return kTypeInt32;
        case 7:  // UINT32
        case 8:  // UINT64
        case 20: // DATE
        case 21: // POS
        case 23: // PACKED
        case 24: // USERID
        case 26: // INT64
            return kTypeInt64;
        case 2: // FLOAT
            return kTypeFloat;
        default:
            return -1; // RL_PROFILESTATS_TYPE_INVALID
    }
}

std::vector<std::uint8_t> decompressStats(const std::vector<std::uint8_t>& input) {
    if (input.size() <= 1) return {};
    const std::uint8_t* source = input.data() + 1;
    const std::size_t sourceSize = input.size() - 1;

    size_t outSize = 0;
    void* inflated = tinfl_decompress_mem_to_heap(source, sourceSize, &outSize, 0);
    if (!inflated) {
        throw std::runtime_error("stats inflate failed");
    }
    std::vector<std::uint8_t> result(static_cast<std::uint8_t*>(inflated),
                                     static_cast<std::uint8_t*>(inflated) + outSize);
    free(inflated); // allocated by MZ_MALLOC inside tinfl
    return result;
}

std::vector<StatEntry> parsePackedStats(const std::vector<std::uint8_t>& buffer) {
    std::vector<StatEntry> stats;
    if (buffer.size() < 6) return stats;

    std::size_t offset = 0;
    const int int64Count = readI16(buffer.data() + offset); offset += 2;
    const int int32Count = readI16(buffer.data() + offset); offset += 2;
    const int floatCount = readI16(buffer.data() + offset); offset += 2;

    auto need = [&buffer, &offset](std::size_t bytes) {
        if (offset + bytes > buffer.size()) {
            throw std::runtime_error("packed stats truncated");
        }
    };

    for (int index = 0; index < int64Count; ++index) {
        need(12);
        StatEntry entry;
        entry.type = kTypeInt64;
        entry.statId = readU32(buffer.data() + offset); offset += 4;
        entry.intValue = readI64(buffer.data() + offset); offset += 8;
        stats.push_back(entry);
    }
    for (int index = 0; index < int32Count; ++index) {
        need(8);
        StatEntry entry;
        entry.type = kTypeInt32;
        entry.statId = readU32(buffer.data() + offset); offset += 4;
        entry.intValue = readI32(buffer.data() + offset); offset += 4;
        stats.push_back(entry);
    }
    for (int index = 0; index < floatCount; ++index) {
        need(8);
        StatEntry entry;
        entry.type = kTypeFloat;
        entry.statId = readU32(buffer.data() + offset); offset += 4;
        entry.floatValue = readF32(buffer.data() + offset); offset += 4;
        stats.push_back(entry);
    }

    return stats;
}

std::vector<StatEntry> parseStatsBase64(const std::string& base64Text) {
    const std::vector<std::uint8_t> buffer = base64Decode(base64Text);
    std::vector<StatEntry> stats;
    std::size_t offset = 0;

    while (offset + 5 <= buffer.size()) {
        StatEntry entry;
        entry.statId = readU32(buffer.data() + offset);
        offset += 4;
        entry.type = static_cast<std::int8_t>(buffer[offset]);
        offset += 1;
        switch (entry.type) {
            case kTypeFloat:
                if (offset + 4 > buffer.size()) throw std::runtime_error("stats truncated (float)");
                entry.floatValue = readF32(buffer.data() + offset);
                offset += 4;
                break;
            case kTypeInt32:
                if (offset + 4 > buffer.size()) throw std::runtime_error("stats truncated (int32)");
                entry.intValue = readI32(buffer.data() + offset);
                offset += 4;
                break;
            case kTypeInt64:
                if (offset + 8 > buffer.size()) throw std::runtime_error("stats truncated (int64)");
                entry.intValue = readI64(buffer.data() + offset);
                offset += 8;
                break;
            default:
                throw std::runtime_error("unknown stats data type");
        }
        stats.push_back(entry);
    }
    return stats;
}

std::vector<std::uint32_t> parseStatsIds(const std::string& base64Text) {
    const std::vector<std::uint8_t> buffer = base64Decode(base64Text);
    std::vector<std::uint32_t> ids;
    std::size_t offset = 0;
    while (offset + 4 <= buffer.size()) {
        ids.push_back(readU32(buffer.data() + offset));
        offset += 4;
    }
    return ids;
}

std::string writeStatsBase64(const std::vector<StatEntry>& stats) {
    std::vector<std::uint8_t> out;
    out.reserve(stats.size() * 13);
    for (const StatEntry& stat : stats) {
        appendU32(out, stat.statId);
        out.push_back(static_cast<std::uint8_t>(stat.type));
        switch (stat.type) {
            case kTypeFloat:
                appendF32(out, static_cast<float>(stat.floatValue));
                break;
            case kTypeInt32:
                appendU32(out, static_cast<std::uint32_t>(stat.intValue));
                break;
            case kTypeInt64:
                appendI64(out, stat.intValue);
                break;
            default:
                continue; // RL_PROFILESTATS_TYPE_INVALID entries are skipped
        }
    }
    return base64Encode(out);
}

std::string writeStatsOnlyValuesBase64(const std::vector<StatEntry>& stats) {
    std::vector<std::uint8_t> out;
    out.reserve(stats.size() * 9);
    for (const StatEntry& stat : stats) {
        out.push_back(static_cast<std::uint8_t>(stat.type));
        switch (stat.type) {
            case kTypeFloat:
                appendF32(out, static_cast<float>(stat.floatValue));
                break;
            case kTypeInt32:
                appendU32(out, static_cast<std::uint32_t>(stat.intValue));
                break;
            case kTypeInt64:
                appendI64(out, stat.intValue);
                break;
            default:
                throw std::runtime_error("unknown stats data type");
        }
    }
    return base64Encode(out);
}

std::vector<StatEntry> parseStatsOnlyValuesBase64(const std::string& base64Text) {
    const std::vector<std::uint8_t> buffer = base64Decode(base64Text);
    std::vector<StatEntry> stats;
    std::size_t offset = 0;
    while (offset < buffer.size()) {
        StatEntry entry;
        entry.type = static_cast<std::int8_t>(buffer[offset]);
        offset += 1;
        switch (entry.type) {
            case kTypeFloat:
                if (offset + 4 > buffer.size()) throw std::runtime_error("stats truncated (float)");
                entry.floatValue = readF32(buffer.data() + offset);
                offset += 4;
                break;
            case kTypeInt32:
                if (offset + 4 > buffer.size()) throw std::runtime_error("stats truncated (int32)");
                entry.intValue = readI32(buffer.data() + offset);
                offset += 4;
                break;
            case kTypeInt64:
                if (offset + 8 > buffer.size()) throw std::runtime_error("stats truncated (int64)");
                entry.intValue = readI64(buffer.data() + offset);
                offset += 8;
                break;
            default:
                throw std::runtime_error("unknown stats data type");
        }
        stats.push_back(entry);
    }
    return stats;
}

std::vector<std::int32_t> parseGroupIds(const std::string& base64Text) {
    const std::vector<std::uint8_t> buffer = base64Decode(base64Text);
    std::vector<std::int32_t> ids;
    std::size_t offset = 0;
    while (offset + 4 <= buffer.size()) {
        ids.push_back(readI32(buffer.data() + offset));
        offset += 4;
    }
    return ids;
}

} // namespace lso::statscodec
