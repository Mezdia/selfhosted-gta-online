#include "lso/version.hpp"

#include <cctype>
#include <cstring>

namespace lso {

namespace {

uint32_t readU32(const uint8_t* data, std::size_t offset) {
    return static_cast<uint32_t>(data[offset]) |
           (static_cast<uint32_t>(data[offset + 1]) << 8) |
           (static_cast<uint32_t>(data[offset + 2]) << 16) |
           (static_cast<uint32_t>(data[offset + 3]) << 24);
}

uint16_t readU16(const uint8_t* data, std::size_t offset) {
    return static_cast<uint16_t>(data[offset]) |
           (static_cast<uint16_t>(data[offset + 1]) << 8);
}

bool isDecimalDigit(char character) {
    return character >= '0' && character <= '9';
}

} // namespace

std::string normalizeVersion(const std::string& value) {
    // Regex-free port of the previous "(\d{1,2})\.(\d{1,2})" search plus the
    // "^\s*(\d{1,2})\s*$" fallback. std::regex drags the libc++ locale
    // machinery into the boot path, which is dead weight (and a crash risk)
    // on ORBIS; the semantics are preserved exactly, including greedy
    // two-digit majors with one-digit backtracking and the raw minor digits.
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (!isDecimalDigit(value[i])) continue;
        for (std::size_t majorLength = 2; majorLength >= 1; --majorLength) {
            const std::size_t majorEnd = i + majorLength;
            if (majorEnd >= value.size() || value[majorEnd] != '.') continue;
            int major = 0;
            bool allDigits = true;
            for (std::size_t k = i; k < majorEnd; ++k) {
                if (!isDecimalDigit(value[k])) { allDigits = false; break; }
                major = major * 10 + (value[k] - '0');
            }
            if (!allDigits) continue;
            std::size_t minorCursor = majorEnd + 1;
            const std::size_t minorStart = minorCursor;
            while (minorCursor < value.size() && isDecimalDigit(value[minorCursor]) &&
                   minorCursor - minorStart < 2) {
                ++minorCursor;
            }
            if (minorCursor > minorStart) {
                return std::to_string(major) + "." + value.substr(minorStart, minorCursor - minorStart);
            }
        }
    }

    std::size_t begin = 0;
    std::size_t end = value.size();
    while (begin < end && (value[begin] == ' ' || value[begin] == '\t' ||
                           value[begin] == '\r' || value[begin] == '\n')) {
        ++begin;
    }
    while (end > begin && (value[end - 1] == ' ' || value[end - 1] == '\t' ||
                           value[end - 1] == '\r' || value[end - 1] == '\n')) {
        --end;
    }
    if (end > begin && end - begin <= 2) {
        int number = 0;
        bool allDigits = true;
        for (std::size_t k = begin; k < end; ++k) {
            if (!isDecimalDigit(value[k])) { allDigits = false; break; }
            number = number * 10 + (value[k] - '0');
        }
        if (allDigits && number >= 50 && number <= 99) {
            return "1." + std::to_string(number);
        }
    }
    return "";
}

std::string parseSfoAppVersion(const uint8_t* data, std::size_t size) {
    if (!data || size < 0x14) return "";
    if (data[0] != 0x00 || data[1] != 0x50 || data[2] != 0x53 || data[3] != 0x46) return "";

    const uint32_t keyTableOffset = readU32(data, 0x08);
    const uint32_t dataTableOffset = readU32(data, 0x0C);
    const uint32_t entryCount = readU32(data, 0x10);

    if (keyTableOffset < 0x14 || dataTableOffset < 0x14) return "";
    if (keyTableOffset > size || dataTableOffset > size) return "";
    if (entryCount > (size - 0x14) / 16) return "";

    for (uint32_t index = 0; index < entryCount; ++index) {
        const std::size_t entryOffset = 0x14 + index * 16;
        const uint16_t keyOffset = readU16(data, entryOffset);
        const uint16_t format = readU16(data, entryOffset + 2);
        const uint32_t length = readU32(data, entryOffset + 4);
        const uint32_t dataOffset = readU32(data, entryOffset + 12);

        if (format != 0x0204 && format != 0x0404) continue;
        if (keyTableOffset + keyOffset >= size) continue;
        if (dataTableOffset + dataOffset > size || length > size - (dataTableOffset + dataOffset)) continue;

        const char* key = reinterpret_cast<const char*>(data + keyTableOffset + keyOffset);
        const std::size_t remaining = size - (keyTableOffset + keyOffset);
        const std::size_t keyLength = strnlen(key, remaining);
        if (keyLength == remaining) continue;

        const std::string keyName(key, keyLength);
        if (keyName != "APP_VER" && keyName != "VERSION") continue;

        const char* value = reinterpret_cast<const char*>(data + dataTableOffset + dataOffset);
        std::size_t valueLength = length;
        while (valueLength > 0 && value[valueLength - 1] == '\0') --valueLength;
        return std::string(value, valueLength);
    }

    return "";
}

bool descriptorMatchesAppVer(const std::string& descriptorVersion, const std::string& appVersion) {
    const std::string descriptor = normalizeVersion(descriptorVersion);
    const std::string actual = normalizeVersion(appVersion);
    if (descriptor == "latest" || descriptorVersion == "latest") return true;
    return !descriptor.empty() && descriptor == actual;
}

} // namespace lso
