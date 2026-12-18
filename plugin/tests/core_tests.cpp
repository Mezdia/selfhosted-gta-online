#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "lso/config.hpp"
#include "lso/descriptor.hpp"
#include "lso/hex.hpp"
#include "lso/patch.hpp"
#include "lso/pattern.hpp"
#include "lso/version.hpp"

namespace {

int failures = 0;

#define CHECK(condition)                                                        \
    do {                                                                        \
        if (!(condition)) {                                                     \
            std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << " " #condition << "\n"; \
            ++failures;                                                         \
        }                                                                       \
    } while (false)

#define CHECK_THROWS_AS(expression, exceptionType)                               \
    do {                                                                        \
        bool caught = false;                                                    \
        try {                                                                   \
            (void)(expression);                                                 \
        } catch (const exceptionType&) {                                        \
            caught = true;                                                      \
        } catch (...) {                                                         \
        }                                                                       \
        if (!caught) {                                                          \
            std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << " expected " #exceptionType << "\n"; \
            ++failures;                                                         \
        }                                                                       \
    } while (false)

void appendU16(std::vector<uint8_t>& data, uint16_t value) {
    data.push_back(static_cast<uint8_t>(value & 0xFF));
    data.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
}

void appendU32(std::vector<uint8_t>& data, uint32_t value) {
    for (int index = 0; index < 4; ++index) {
        data.push_back(static_cast<uint8_t>((value >> (index * 8)) & 0xFF));
    }
}

std::vector<uint8_t> makeSfo(const std::string& appVersion) {
    const std::string keys = std::string("APP_VER") + '\0' + "TITLE_ID" + '\0';
    const std::string values = appVersion + '\0' + "CUSA00000" + '\0';

    std::vector<uint8_t> data;
    data.insert(data.end(), {0x00, 0x50, 0x53, 0x46});
    appendU32(data, 0x00000101);
    const uint32_t keyTableOffset = 0x14 + 2 * 16;
    const uint32_t dataTableOffset = keyTableOffset + static_cast<uint32_t>(keys.size());
    appendU32(data, keyTableOffset);
    appendU32(data, dataTableOffset);
    appendU32(data, 2);

    appendU16(data, 0);
    appendU16(data, 0x0204);
    appendU32(data, static_cast<uint32_t>(appVersion.size() + 1));
    appendU32(data, static_cast<uint32_t>(appVersion.size() + 1));
    appendU32(data, 0);

    appendU16(data, 8);
    appendU16(data, 0x0204);
    appendU32(data, 10);
    appendU32(data, 10);
    appendU32(data, static_cast<uint32_t>(appVersion.size() + 1));

    data.insert(data.end(), keys.begin(), keys.end());
    data.insert(data.end(), values.begin(), values.end());
    return data;
}

void testPattern() {
    const lso::Pattern pattern = lso::parsePattern("48 8B ?? 05 A?");
    const uint8_t data[] = {0x00, 0x48, 0x8B, 0x12, 0x05, 0xA7, 0x00};

    CHECK(lso::patternMatches(data, sizeof(data), pattern, 1));
    CHECK(!lso::patternMatches(data, sizeof(data), pattern, 2));
    CHECK(lso::findPattern(data, sizeof(data), pattern) == 1);
    CHECK(lso::findAllPatterns(data, sizeof(data), pattern).size() == 1);
    CHECK(lso::findPattern(data, sizeof(data), lso::parsePattern("FF FF FF")) == lso::kNoMatch);
}

void testHex() {
    const std::vector<uint8_t> bytes = lso::hexToBytes("DE AD be ef");
    CHECK(bytes.size() == 4);
    CHECK(bytes[0] == 0xDE && bytes[3] == 0xEF);
    CHECK(lso::bytesToHex(bytes.data(), bytes.size()) == "deadbeef");
    CHECK_THROWS_AS(lso::hexToBytes("abc"), std::invalid_argument);
}

void testConfig() {
    const lso::Config config = lso::parseConfig(
        "[Server]\n"
        "host = \"ps4.local\"\n"
        "port = 443\n"
        "useHttps = true\n"
        "[Auth]\n"
        "mode = local\n"
        "[Patch]\n"
        "enable60Fps = true\n"
        "enableCompat = false\n"
        "[Relay]\n"
        "port = 6677\n"
    );

    CHECK(config.serverHost == "ps4.local");
    CHECK(config.serverPort == 443);
    CHECK(config.useHttps);
    CHECK(config.authMode == "local");
    CHECK(config.enable60Fps);
    CHECK(!config.enableCompat);
    CHECK(config.relayPort == 6677);
}

void testVersion() {
    CHECK(lso::normalizeVersion("01.57") == "1.57");
    CHECK(lso::normalizeVersion("1.57") == "1.57");
    CHECK(lso::normalizeVersion("57") == "1.57");
    CHECK(lso::normalizeVersion("Grand Theft Auto V 1.57") == "1.57");
    CHECK(lso::descriptorMatchesAppVer("latest", "1.57"));
    CHECK(lso::descriptorMatchesAppVer("1.57", "01.57"));
    CHECK(!lso::descriptorMatchesAppVer("1.57", "1.58"));
}

void testSfo() {
    const std::vector<uint8_t> sfo = makeSfo("01.57");
    CHECK(lso::parseSfoAppVersion(sfo.data(), sfo.size()) == "01.57");
    CHECK(lso::parseSfoAppVersion(nullptr, 0).empty());
}

void testDescriptor() {
    const std::string json = R"({
        "appVer": "1.57",
        "buildId": "test-build",
        "status": "needs-validation",
        "patterns": [{"name": "target", "pattern": "48 8B ?? 05"}],
        "patches": [{"name": "nop", "find": "90 90", "replace": "CC CC"}],
        "hostStrings": [{"find": "ros.rockstargames.com", "replace": "ps4.local"}],
        "certPattern": "AA ?? BB"
    })";

    const lso::VersionDescriptor descriptor = lso::parseDescriptor(json);
    CHECK(descriptor.appVer == "1.57");
    CHECK(descriptor.buildId == "test-build");
    CHECK(descriptor.patterns.size() == 1);
    CHECK(descriptor.patches.size() == 1);
    CHECK(descriptor.hostStrings.size() == 1);
    CHECK(descriptor.certPattern == "AA ?? BB");
    CHECK(descriptor.patterns[0].compiled.size() == 4);
}

void testPatch() {
    uint8_t buffer[64] = {};
    const std::string original = "ros.rockstargames.com";
    std::memcpy(buffer, original.data(), original.size());

    CHECK(lso::replaceString(buffer, sizeof(buffer), original, "ps4.local") == 1);
    CHECK(std::string(reinterpret_cast<char*>(buffer)) == "ps4.local");

    uint8_t code[] = {0x90, 0x90, 0x90};
    CHECK(lso::applyHexPatch(code, sizeof(code), "90 90", "CC CC"));
    CHECK(code[0] == 0xCC && code[1] == 0xCC);
    CHECK(!lso::applyHexPatch(code, sizeof(code), "AA AA", "CC CC"));
}

} // namespace

int main() {
    testPattern();
    testHex();
    testConfig();
    testVersion();
    testSfo();
    testDescriptor();
    testPatch();

    if (failures != 0) {
        std::cerr << failures << " test(s) failed\n";
        return 1;
    }

    std::cout << "all plugin core tests passed\n";
    return 0;
}
