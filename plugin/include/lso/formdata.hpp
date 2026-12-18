#pragma once

#include <cstdint>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace lso {

// Parsed request body after RC4 decryption. Mirrors parseFormData() and
// rawDataExtractor() in the reference middleware.
struct FormPart {
    std::map<std::string, std::string> headers; // lowercased header names
    std::vector<uint8_t> body;
};

struct FormData {
    enum class Kind { UrlEncoded, Json, Multipart, Unsupported };

    Kind kind = Kind::Unsupported;
    std::map<std::string, std::string> fields; // urlencoded + json scalar fields
    std::vector<FormPart> parts;               // multipart parts in order
    std::vector<uint8_t> raw;                  // decrypted bytes as received
    std::string rawJson;                       // original JSON text for object bodies
};

// Throws std::invalid_argument on unsupported content types (like the
// reference). contentType is the full header value.
FormData parseFormData(const std::string& contentType, const std::vector<uint8_t>& decrypted);

// Result of the reference rawDataExtractor(): form fields plus the binary
// "data" value (WriteStats) kept as raw bytes.
struct RawDataFields {
    std::map<std::string, std::string> fields;
    bool hasBinaryData = false;
    std::vector<uint8_t> dataBytes; // binary value of the "data" key
};

RawDataFields extractRawData(const std::vector<uint8_t>& raw);

// Percent-decoding compatible with node querystring ('+' becomes a space).
std::string decodeURIComponentValue(const std::string& value);

// Content-type classification used by middleware to pick a parse path.
FormData::Kind classifyContentType(const std::string& contentType);

} // namespace lso
