// Host tests for the wire-protocol primitives. Parity vectors were generated
// from the Node reference implementation with tools/make-parity-vectors.mjs.

#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#include "lso/b64.hpp"
#include "lso/formdata.hpp"
#include "lso/hex.hpp"
#include "lso/json.hpp"
#include "lso/json_writer.hpp"
#include "lso/rc4codec.hpp"
#include "lso/sha1.hpp"
#include "lso/sha256.hpp"
#include "lso/statscodec.hpp"
#include "lso/useragent.hpp"
#include "lso/xmlbuilder.hpp"

namespace {

int failures = 0;

void CHECK_REPORT(int line) {
    std::fprintf(stderr, "[FAIL] line %d\n", line);
    std::fflush(stderr);
    ++failures;
}

void CHECK_EQ_REPORT(int line, const std::string& actual, const std::string& expected) {
    std::fprintf(stderr, "[FAIL-STR] line %d\nact=%.160s\nexp=%.160s\n", line,
                 actual.substr(0, 160).c_str(), expected.substr(0, 160).c_str());
    std::fflush(stderr);
    ++failures;
}

#define CHECK(condition)                                              \
    do {                                                              \
        if (!(condition)) {                                           \
            CHECK_REPORT(__LINE__);                                   \
        }                                                             \
    } while (0)

#define CHECK_EQ_STR(actual, expected)                                \
    do {                                                              \
        if (!((actual) == (expected))) {                              \
            CHECK_EQ_REPORT(__LINE__, (actual), (expected));          \
        }                                                             \
    } while (0)

std::vector<uint8_t> hexBytes(const std::string& hex) {
    std::vector<uint8_t> bytes;
    int high = -1;
    for (char character : hex) {
        if (character == ' ') continue;
        int nibble;
        if (character >= '0' && character <= '9') nibble = character - '0';
        else if (character >= 'a' && character <= 'f') nibble = character - 'a' + 10;
        else if (character >= 'A' && character <= 'F') nibble = character - 'A' + 10;
        else nibble = -1;
        if (nibble < 0) throw std::invalid_argument("bad hex");
        if (high < 0) {
            high = nibble;
        } else {
            bytes.push_back(static_cast<uint8_t>((high << 4) | nibble));
            high = -1;
        }
    }
    return bytes;
}

std::string bytesText(const std::vector<uint8_t>& bytes) {
    return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

// ---------------- base64 ----------------

void testBase64() {
    CHECK_EQ_STR(lso::base64Encode(nullptr, 0), "");
    CHECK_EQ_STR(lso::base64Encode(reinterpret_cast<const uint8_t*>("f"), 1), "Zg==");
    CHECK_EQ_STR(lso::base64Encode(reinterpret_cast<const uint8_t*>("fo"), 2), "Zm8=");
    CHECK_EQ_STR(lso::base64Encode(reinterpret_cast<const uint8_t*>("foo"), 3), "Zm9v");
    CHECK_EQ_STR(lso::base64Encode(reinterpret_cast<const uint8_t*>("foob"), 4), "Zm9vYg==");
    CHECK_EQ_STR(lso::base64Encode(reinterpret_cast<const uint8_t*>("fooba"), 5), "Zm9vYmE=");
    CHECK_EQ_STR(lso::base64Encode(reinterpret_cast<const uint8_t*>("foobar"), 6), "Zm9vYmFy");

    CHECK(bytesText(lso::base64Decode("Zm9vYmFy")) == "foobar");
    CHECK(bytesText(lso::base64Decode("Zg==")) == "f");
    CHECK(bytesText(lso::base64Decode("Zm9vYg")) == "foob"); // padding optional

    CHECK_EQ_STR(lso::base64UrlEncode(reinterpret_cast<const uint8_t*>("\xfb\xff"), 2), "-_8");
    CHECK(bytesText(lso::base64UrlDecode("-_8")) == std::string("\xfb\xff", 2));
}

// ---------------- SHA-1 / SHA-256 ----------------

void testSha1() {
    const std::vector<uint8_t> abc = lso::sha1Digest("abc");
    CHECK_EQ_STR(lso::base64Encode(abc), "qZk+NkcGgWq6PiVxeFDCbJzQ2J0="); // a9993e36...
    const std::vector<uint8_t> empty = lso::sha1Digest("");
    CHECK_EQ_STR(lso::base64Encode(empty), "2jmj7l5rSw0yVb/vlWAYkK/YBwk="); // da39a3ee...
    // 64+ byte input crosses the block boundary.
    const std::string longInput(100, 'x');
    const std::vector<uint8_t> digest = lso::sha1Digest(longInput);
    CHECK_EQ_STR(lso::base64Encode(digest), "UOSDaQ7EgfSvf2+1JLK5nrFxZWU=");
}

void testSha256() {
    CHECK_EQ_STR(lso::sha256Hex("abc"),
                 "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK_EQ_STR(lso::sha256Hex(""),
                 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    // Reference hashSecret shape: sha256("pepper:value").
    CHECK_EQ_STR(lso::sha256Hex("lso-development-secret:C1"),
                 "56ad288665948c1d4f250a1ae1e6f126bd19c461a1cc5461b6ab26ae08b89eda");
}

// ---------------- RC4 codec ----------------

void testRc4Codec() {
    using namespace lso::rc4codec;

    // Standard RC4 stream-cipher vectors (public test suite) — validates the
    // KSA/PRGA inside cipher() against the well-known algorithm, independent
    // of the ROS platform-key envelope.
    const std::string keyString = "Key";
    const std::string plaintextString = "Plaintext";
    const Bytes keyVector = cipher(Bytes(keyString.begin(), keyString.end()),
                                   Bytes(plaintextString.begin(), plaintextString.end()));
    CHECK_EQ_STR(lso::bytesToHex(keyVector.data(), keyVector.size()), "bbf316e8d940af0ad3");

    const std::string wikiKey = "Wiki";
    const std::string wikiPlain = "pedia";
    const Bytes wikiVector = cipher(Bytes(wikiKey.begin(), wikiKey.end()),
                                    Bytes(wikiPlain.begin(), wikiPlain.end()));
    CHECK_EQ_STR(lso::bytesToHex(wikiVector.data(), wikiVector.size()), "1021bf0420");

    const std::string sessionKey = "AwoRGB8mLTQ7QklQV15lbHN6";

    // Parity vector: reference encryptor output (PS4, with session key).
    const std::string plaintext =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Result><Status>1</Status>"
        "<Nickname>ParityPlayer</Nickname><SessionKey>ABcDeFgHiJkLmNoPqRsT</SessionKey>"
        "<PosixTime>1762900000</PosixTime></Result>";
    const std::vector<uint8_t> expectedWire = hexBytes(
        "9a 03 ac cc 86 b5 fc 17 4b 38 9a ce 42 13 63 38 9a c7 c8 9a 5c a2 66 9a de b3 5e fc bf 97 72 f8 3c 75 e6 a4 be 24 30 4a 0b e4 e7 9e 79 73 f0 7b 36 bf b6 b0 13 0c 98 9d 64 a4 5c 29 93 47 b9 99 c1 2a 80 67 c8 43 78 fb fc 0d 80 b6 fa 24 49 1f 72 ff 9f 44 53 9a 0b eb 6e 5e 00 84 4f 48 86 67 a8 89 8d 75 de 3e ff a1 e9 c7 c6 3a 4e 5b af 4f 48 8c 34 01 87 9e 66 66 11 dc f2 b7 ec 56 c6 37 43 47 44 db b8 de 49 c9 45 40 b1 17 50 49 e9 0d aa 0d 5d 15 66 93 3b 85 81 1c 17 03 08 45 a3 13 13 75 c8 6b dd e0 ac 1f 6f d8 45 b4 f5 97 7d 67 8a 26 a6 05 f2 fc 66 a7 3e 66 30 b5 f7 c2 44 c1 71 2f 66 6f 36 7f 76 fa 61 9d cb e9 d4 d2 07 fe 90 e5 2b 9d 3a 3a aa a2 ca 84 88 e2 a4 e4 0f 84");

    const Bytes encrypted = encryptMessage(
        Bytes(plaintext.begin(), plaintext.end()), sessionKey, "PS4");
    CHECK(encrypted == expectedWire);

    // Reference decryptor behavior on the same wire: output begins with the
    // decrypted 4-byte block-size field.
    const Bytes decryptedWithPrefix = decryptResponseMessage(expectedWire, sessionKey, "PS4");
    CHECK_EQ_STR(bytesText(decryptedWithPrefix),
                 std::string("\x00\x00\x04\x00", 4) + plaintext);

    // Round trip through our own codec is exact.
    CHECK_EQ_STR(bytesText(decryptResponseMessage(encrypted, sessionKey, "PS4")),
                 std::string("\x00\x00\x04\x00", 4) + plaintext);

    // Multi-block (>1024 byte) response round trip exercises the block-aware
    // decrypt path with interleaved sha1 trailers.
    std::string largePlaintext;
    for (int index = 0; index < 50; ++index) {
        largePlaintext += "<Row n=\"" + std::to_string(index) + "\">0123456789</Row>";
    }
    const Bytes largeWire = encryptMessage(Bytes(largePlaintext.begin(), largePlaintext.end()), sessionKey, "PS4");
    const Bytes largeDecrypted = decryptResponseMessage(largeWire, sessionKey, "PS4");
    CHECK_EQ_STR(bytesText(largeDecrypted), std::string("\x00\x00\x04\x00", 4) + largePlaintext);

    // No-session vector (login request shape) + PCROS platform parity. The
    // preamble is the pristine wire (the reference decryptor mutates its input
    // buffer through Buffer.slice aliasing; our decrypt keeps the wire const).
    const std::vector<uint8_t> noSessionWire = hexBytes(
        "99 09 bd d4 99 93 d1 23 70 7a d3 9e 15 4d 06 54 9a c7 c8 9a 09 ee 6d 82 d7 e1 61 fd f0 a5 59 a6 60 0b 80 a6 a4 51 54 5f 58 bd bc c8 2d 3c ff 69 7f f5 a0 8b 31 44 9d f3 08 d5 4d 2f b3 67 98 d8 f6 5b f8 71 91 12 3c be be 15 d6 eb b8 12 6b 1b 74 f9 85 15 01 e9 53 a6 30 07 f5 10 55 20 b8 1f f1 cb 25 6c d6 be 48 f0 3e f8 01 56 92 81");
    const Bytes requestPlain = decryptResponseMessage(noSessionWire, "", "PS4");
    CHECK_EQ_STR(bytesText(requestPlain),
                 std::string("\x00\x00\x04\x00", 4) +
                     "issuerId=AB12CD34EF567890&authCode=LSO-TEST-CODE-0001&gameVersion=1.57");

    const std::vector<uint8_t> pcrosWire = hexBytes(
        "41 73 1f 7f fc 22 04 e8 77 ee 75 1c e9 47 5b 31 9a c7 c8 9a 09 ee 6d 82 d7 e1 61 fd f0 a5 59 a6 60 0b 80 a6 a4 51 54 5f 58 bd bc c8 2d 3c ff 69 7f f5 a0 8b 31 44 9d f3 08 d5 4d 2f b3 67 98 d8 f6 5b f8 71 91 12 3c be be 15 d6 eb b8 12 6b 1b 74 f9 85 15 01 e9 53 a6 30 07 31 77 de 8a 8a f9 98 5d 5d e1 f2 a1 61 41 c3 ce cd 8f 42 04");
    CHECK(decryptResponseMessage(pcrosWire, sessionKey, "PCROS").size() ==
          std::string("\x00\x00\x04\x00", 4).size() +
              strlen("issuerId=AB12CD34EF567890&authCode=LSO-TEST-CODE-0001&gameVersion=1.57"));

    // Unknown platform falls back to PCROS.
    const Bytes fallback = encryptMessage(Bytes(plaintext.begin(), plaintext.end()), sessionKey, "UNKNOWN");
    const Bytes pcros = encryptMessage(Bytes(plaintext.begin(), plaintext.end()), sessionKey, "PCROS");
    CHECK(fallback == pcros);
    CHECK(isKnownPlatform("PS4"));
    CHECK(isKnownPlatform("PS5"));
    CHECK(!isKnownPlatform("WIIU"));

    // Request-format round trips (client wire: no size field) with and without
    // a session key, small and multi-block.
    const Bytes requestWire = encryptRequestMessage(Bytes(plaintext.begin(), plaintext.end()), "", "PS4");
    CHECK_EQ_STR(bytesText(decryptMessage(requestWire, "", "PS4")), plaintext);
    const Bytes requestWireKeyed = encryptRequestMessage(
        Bytes(plaintext.begin(), plaintext.end()), sessionKey, "PS4");
    CHECK_EQ_STR(bytesText(decryptMessage(requestWireKeyed, sessionKey, "PS4")), plaintext);
    const Bytes largeRequestWire =
        encryptRequestMessage(Bytes(largePlaintext.begin(), largePlaintext.end()), sessionKey, "PS4");
    CHECK_EQ_STR(bytesText(decryptMessage(largeRequestWire, sessionKey, "PS4")), largePlaintext);
}

// ---------------- user agent ----------------

void testUserAgent() {
    // Build an encoded UA the same way the game does: 4-byte random prefix,
    // KVP XORed with the prefix, then base64.
    const std::string kvp = "e=1,t=gta5,p=PS4,v=33,s=0,a=4098813";
    const uint8_t prefix[4] = {0x2A, 0x7F, 0x11, 0xC3};
    std::vector<uint8_t> payload(kvp.begin(), kvp.end());
    for (std::size_t index = 0; index < payload.size(); ++index) {
        payload[index] ^= prefix[index % 4];
    }
    std::vector<uint8_t> encoded;
    encoded.insert(encoded.end(), prefix, prefix + 4);
    encoded.insert(encoded.end(), payload.begin(), payload.end());
    const std::string header = "ros " + lso::base64Encode(encoded);

    lso::UserAgentInfo info;
    CHECK(lso::decodeRosUserAgent(header, info));
    CHECK(info.encryption == 1);
    CHECK(info.titleName == "gta5");
    CHECK(info.platformName == "PS4");
    CHECK(info.version == 33);
    CHECK(info.sessionId == 0);
    CHECK(info.accountId == 4098813);
    CHECK_EQ_STR(lso::userAgentPlatformUpper(info), "PS4");

    lso::UserAgentInfo junk;
    CHECK(!lso::decodeRosUserAgent("Mozilla/5.0", junk));
    CHECK(!lso::decodeRosUserAgent("ros ", junk));
}

// ---------------- form data ----------------

void testFormData() {
    using lso::FormData;
    CHECK(lso::classifyContentType("application/x-www-form-urlencoded") == FormData::Kind::UrlEncoded);
    CHECK(lso::classifyContentType("application/json; charset=utf-8") == FormData::Kind::Json);
    CHECK(lso::classifyContentType("multipart/form-data; boundary=X") == FormData::Kind::Multipart);
    CHECK(lso::classifyContentType("text/plain") == FormData::Kind::Unsupported);

    const FormData form = lso::parseFormData(
        "application/x-www-form-urlencoded",
        std::vector<uint8_t>({'t', 'i', 'c', 'k', 'e', 't', '=', 'A', '%', '2', 'B', 'B', '&', 'n', 'a', 'm', 'e', '=', 'a', 'b', '+', 'c'}));
    CHECK(form.kind == FormData::Kind::UrlEncoded);
    CHECK(form.fields.at("ticket") == "A+B");
    CHECK(form.fields.at("name") == "ab c");

    // Binary "data" extraction (WriteStats).
    const std::string raw = "ticket=T1&data=";
    std::vector<uint8_t> rawBytes(raw.begin(), raw.end());
    rawBytes.push_back(0x01);
    rawBytes.push_back(0xAB);
    rawBytes.push_back(0x00);
    rawBytes.push_back(0xFF);
    const lso::RawDataFields extracted = lso::extractRawData(rawBytes);
    CHECK(extracted.fields.at("ticket") == "T1");
    CHECK(extracted.hasBinaryData);
    CHECK((extracted.dataBytes == std::vector<uint8_t>{0x01, 0xAB, 0x00, 0xFF}));

    // Multipart parsing with content-disposition.
    const std::string boundary = "XbOuNdArY123";
    std::vector<uint8_t> multi;
    auto append = [&multi](const std::string& text) {
        multi.insert(multi.end(), text.begin(), text.end());
    };
    append("--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"shot.png\"\r\nContent-Type: image/png\r\n\r\n");
    multi.push_back(0x89);
    multi.push_back(0x50);
    append("\r\n--" + boundary + "\r\nContent-Disposition: form-data; name=\"ticket\"\r\n\r\nABC\r\n--" + boundary + "--\r\n");
    const FormData multipart = lso::parseFormData(
        "multipart/form-data; boundary=" + boundary, multi);
    CHECK(multipart.kind == FormData::Kind::Multipart);
    CHECK(multipart.parts.size() == 2);
    CHECK(multipart.parts[0].headers.at("filename") == "shot.png");
    CHECK((multipart.parts[0].body == std::vector<uint8_t>{0x89, 0x50}));
    CHECK(multipart.fields.at("ticket") == "ABC");
}

// ---------------- JSON writer ----------------

void testJsonWriter() {
    using namespace lso::json;
    Value list;
    list.type = Type::Array;
    list.array = {numberFrom(1), stringFrom("x")};
    const Value obj = objectFrom({
        {"status", stringFrom("ok")},
        {"count", numberFrom(3)},
        {"big", numberFrom(1762900000)},
        {"flag", boolFrom(true)},
        {"nested", objectFrom({{"a", numberFrom(1)}})},
        {"list", std::move(list)},
    });
    CHECK_EQ_STR(write(obj),
                 "{\"status\":\"ok\",\"count\":3,\"big\":1762900000,\"flag\":true,"
                 "\"nested\":{\"a\":1},\"list\":[1,\"x\"]}");

    const Value parsed = parse("{\"ticket\":\"a\\\"b\",\"n\":-12}");
    CHECK_EQ_STR(write(parsed), "{\"ticket\":\"a\\\"b\",\"n\":-12}");

    // Surrogate pairs (e.g. emoji in UGC job names) decode to 4-byte UTF-8;
    // unpaired surrogates substitute U+FFFD instead of emitting invalid UTF-8.
    const Value emoji = parse("{\"name\":\"\\uD83D\\uDE00\"}");
    CHECK_EQ_STR(emoji.getString("name") ? *emoji.getString("name") : std::string(),
                 "\xF0\x9F\x98\x80");
    const Value stray = parse("{\"name\":\"\\uD83D\"}");
    CHECK_EQ_STR(stray.getString("name") ? *stray.getString("name") : std::string(),
                 "\xEF\xBF\xBD");
}

// ---------------- XML builder ----------------

void testXmlBuilder() {
    using namespace lso::xmlb;

    // Compact render of the reference ticket shape.
    Node privileges = Node::element("Privs").arrayStyled();
    Node p1 = Node::element("p");
    p1.attr("id", static_cast<std::int64_t>(1)).attr("g", "true").attr("ed", "2147483647000");
    privileges.addChild(p1);
    Node p2 = Node::element("p");
    p2.attr("id", static_cast<std::int64_t>(2)).attr("g", "true").attr("ed", "2147483647000");
    privileges.addChild(p2);

    Node services = Node::element("Services");
    services.arrayStyled().attr("count", static_cast<std::int64_t>(2));
    for (const char* endpoint : {"https://ros.example/", "https://mm.example/"}) {
        Node service = Node::element("Service").arrayStyled();
        service.addChild(Node::element("ep").text(endpoint));
        service.addChild(Node::element("h").text("prod"));
        services.addChild(service);
    }

    Node result = Node::element("Result").arrayStyled();
    result.addChild(Node::element("Status").text(static_cast<std::int64_t>(1)));
    result.addChild(Node::element("Nickname").text("Parity<Player>"));
    result.addChild(std::move(privileges));
    result.addChild(std::move(services));
    result.addChild(Node::element("SslServices").attr("count", "0"));
    result.addChild(Node::element("Empty").arrayStyled());

    CHECK_EQ_STR(result.render("", true),
                 "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                 "<Result>"
                 "<Status>1</Status>"
                 "<Nickname>Parity&lt;Player&gt;</Nickname>"
                 "<Privs><p id=\"1\" g=\"true\" ed=\"2147483647000\"/><p id=\"2\" g=\"true\" ed=\"2147483647000\"/></Privs>"
                 "<Services count=\"2\">"
                 "<Service><ep>https://ros.example/</ep><h>prod</h></Service>"
                 "<Service><ep>https://mm.example/</ep><h>prod</h></Service>"
                 "</Services>"
                 "<SslServices count=\"0\"/>"
                 "<Empty></Empty>"
                 "</Result>");

    // Indented generateError shape.
    Node response = Node::element("Response").arrayStyled();
    response.attr("xmlns:xsd", "http://www.w3.org/2001/XMLSchema");
    response.addChild(Node::element("Status").text("1"));
    Node error = Node::element("Error");
    error.attr("Code", "INVALID");
    error.text("bad request");
    response.addChild(std::move(error));

    CHECK_EQ_STR(response.render("  ", true),
                 "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                 "  <Response xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\">\n"
                 "    <Status>1</Status>\n"
                 "    <Error Code=\"INVALID\">bad request</Error>\n"
                 "  </Response>");
}

// ---------------- stats codec ----------------

void testStatsCodec() {
    using namespace lso::statscodec;

    // Packed parity vector (from the reference deflate pipeline).
    const std::vector<uint8_t> dataField = hexBytes(
        "01 63 60 62 60 62 60 f2 0b 96 ba c1 c0 c0 c0 90 29 bc 43 41 ea db 84 49 ff 21 e0 4b 63 a3 5c 2d 03 63 db 02 b5 95 36 01 0c 0c 0c 5a 2b 7e 7e 8b 77 f0 f8 7a 38 94 eb dc 96 fd 40 0d 00");
    const std::vector<uint8_t> inflated = decompressStats(dataField);
    const std::vector<uint8_t> expectedPacked = hexBytes(
        "00 02 00 02 00 02 4e 53 1a d8 00 00 00 00 69 13 b8 20 1a f6 90 92 ff ff ff ff ff ff ff f4 81 81 1e 7d 00 01 86 a0 26 a9 3c 50 00 00 00 2a a8 f9 f6 5f 40 48 f5 c3 55 0a ce b4 bf 00 00 00");
    CHECK(inflated == expectedPacked);

    const std::vector<StatEntry> parsed = parsePackedStats(inflated);
    CHECK(parsed.size() == 6);
    CHECK(parsed[0].statId == 1314069208u && parsed[0].type == kTypeInt64 && parsed[0].intValue == 1762900000);
    CHECK(parsed[1].statId == 452366482u && parsed[1].type == kTypeInt64 && parsed[1].intValue == -12);
    CHECK(parsed[2].statId == 2172722813u && parsed[2].type == kTypeInt32 && parsed[2].intValue == 100000);
    CHECK(parsed[3].statId == 648625232u && parsed[3].type == kTypeInt32 && parsed[3].intValue == 42);
    CHECK(parsed[4].statId == 2834953823u && parsed[4].type == kTypeFloat);
    CHECK(parsed[4].floatValue > 3.13 && parsed[4].floatValue < 3.15);
    CHECK(parsed[5].statId == 1426771636u && parsed[5].type == kTypeFloat && parsed[5].floatValue == -0.5);

    // Writer parity vector.
    const std::vector<StatEntry> writerEntries = {
        {1314069208u, kTypeInt64, 1762900000, 0.0},
        {2172722813u, kTypeInt32, 100000, 0.0},
        {2834953823u, kTypeFloat, 0, 3.14},
    };
    CHECK_EQ_STR(writeStatsBase64(writerEntries), "TlMa2AAAAAAAaRO4IIGBHn0EAAGGoKj59l8DQEj1ww==");

    // writeStatsOnlyValues parity vector + inverse parser round trip.
    const std::vector<StatEntry> onlyValues = {
        {0u, kTypeInt32, 123456, 0.0},
        {0u, kTypeFloat, 0, -2.5},
        {0u, kTypeInt64, 9999999999, 0.0},
    };
    const std::string onlyValuesBase64 = writeStatsOnlyValuesBase64(onlyValues);
    CHECK_EQ_STR(onlyValuesBase64, "BAAB4kADwCAAAAAAAAACVAvj/w==");
    const std::vector<StatEntry> onlyParsed = parseStatsOnlyValuesBase64(onlyValuesBase64);
    CHECK(onlyParsed.size() == 3);
    CHECK(onlyParsed.size() == 3 && onlyParsed[0].type == kTypeInt32 && onlyParsed[0].intValue == 123456);
    CHECK(onlyParsed.size() == 3 && onlyParsed[1].type == kTypeFloat && onlyParsed[1].floatValue == -2.5);
    CHECK(onlyParsed.size() == 3 && onlyParsed[2].type == kTypeInt64 && onlyParsed[2].intValue == 9999999999);

    // Stats ids parsing.
    const std::vector<uint32_t> ids = parseStatsIds("gfEmYE5J5JI=");
    CHECK((ids == std::vector<uint32_t>{0x81F12660u, 0x4E49E492u}));

    // Group ids parsing (signed big-endian).
    const std::vector<int32_t> groups = parseGroupIds(lso::base64Encode(
        std::vector<uint8_t>{0x00, 0x00, 0x00, 0x01, 0xFF, 0xFF, 0xFF, 0xFE}));
    CHECK((groups == std::vector<int32_t>{1, -2}));

    // Round trip through the writer/parser.
    const std::vector<StatEntry> roundTrip = parseStatsBase64(writeStatsBase64(parsed));
    CHECK(roundTrip.size() == parsed.size());
    CHECK(roundTrip[0].intValue == 1762900000);
    CHECK(roundTrip[5].floatValue == -0.5);

    // Expected profile stat type mapping.
    CHECK(expectedProfileStatType(1) == kTypeInt32);
    CHECK(expectedProfileStatType(2) == kTypeFloat);
    CHECK(expectedProfileStatType(7) == kTypeInt64);
    CHECK(expectedProfileStatType(3) == -1);
}

} // namespace

int main() {
    testBase64();
    testSha1();
    testSha256();
    testRc4Codec();
    testUserAgent();
    testFormData();
    testJsonWriter();
    testXmlBuilder();
    testStatsCodec();

    if (failures != 0) {
        return 1;
    }
    return 0;
}
