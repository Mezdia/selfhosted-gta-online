#include "lso/formdata.hpp"

#include "lso/json.hpp"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace lso {

namespace {

std::string toLowerAscii(const std::string& value) {
    std::string result = value;
    for (char& character : result) {
        character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
    }
    return result;
}

int hexValue(char character) {
    if (character >= '0' && character <= '9') return character - '0';
    if (character >= 'a' && character <= 'f') return character - 'a' + 10;
    if (character >= 'A' && character <= 'F') return character - 'A' + 10;
    return -1;
}

void findBytes(const std::vector<uint8_t>& haystack,
               const std::vector<uint8_t>& needle,
               std::size_t start,
               std::size_t& outIndex,
               bool& outFound) {
    outFound = false;
    outIndex = 0;
    if (needle.empty() || haystack.size() < needle.size() || start > haystack.size() - needle.size()) return;
    for (std::size_t index = start; index <= haystack.size() - needle.size(); ++index) {
        std::size_t probe = 0;
        while (probe < needle.size() && haystack[index + probe] == needle[probe]) ++probe;
        if (probe == needle.size()) {
            outIndex = index;
            outFound = true;
            return;
        }
    }
}

std::vector<uint8_t> toBytes(const std::string& text) {
    return std::vector<uint8_t>(text.begin(), text.end());
}

std::string toString(const std::vector<uint8_t>& bytes) {
    return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

void parseContentDisposition(const std::string& header, std::map<std::string, std::string>& fields) {
    std::size_t position = 0;
    while (position < header.size()) {
        std::size_t semicolon = header.find(';', position);
        if (semicolon == std::string::npos) semicolon = header.size();
        std::string piece = header.substr(position, semicolon - position);
        position = semicolon + 1;

        while (!piece.empty() && std::isspace(static_cast<unsigned char>(piece.front()))) piece.erase(piece.begin());
        while (!piece.empty() && std::isspace(static_cast<unsigned char>(piece.back()))) piece.pop_back();
        if (piece.empty()) continue;

        const std::size_t equals = piece.find('=');
        if (equals == std::string::npos) continue;
        const std::string key = toLowerAscii(piece.substr(0, equals));
        std::string value = piece.substr(equals + 1);
        if (value.size() >= 2 && value.front() == '"' && value.back() == '"') {
            value = value.substr(1, value.size() - 2);
        }
        fields[key] = value;
    }
}

std::vector<FormPart> parseMultipart(const std::vector<uint8_t>& data, const std::string& boundary) {
    const std::vector<uint8_t> boundaryBytes = toBytes(boundary);
    const std::vector<uint8_t> crlf = toBytes("\r\n");
    const std::vector<uint8_t> headerSeparator = toBytes("\r\n\r\n");

    std::vector<FormPart> parts;

    // RFC 2046 framing: dash-boundary, optional CRLF, part content, CRLF,
    // next dash-boundary ... closing "--" delimiter ends the body.
    std::size_t boundaryStart;
    bool found;
    findBytes(data, boundaryBytes, 0, boundaryStart, found);
    if (!found) return parts;

    auto emitPart = [&](std::size_t contentStart, std::size_t contentEnd) {
        if (contentEnd <= contentStart || contentEnd > data.size()) return;
        const std::vector<uint8_t> partData(data.begin() + contentStart, data.begin() + contentEnd);

        std::size_t headersEndIndex;
        findBytes(partData, headerSeparator, 0, headersEndIndex, found);
        if (!found) return;

        FormPart part;
        const std::string headerBlock(reinterpret_cast<const char*>(partData.data()), headersEndIndex);
        std::size_t linePosition = 0;
        while (linePosition < headerBlock.size()) {
            std::size_t lineEnd = headerBlock.find("\r\n", linePosition);
            if (lineEnd == std::string::npos) lineEnd = headerBlock.size();
            const std::string line = headerBlock.substr(linePosition, lineEnd - linePosition);
            linePosition = lineEnd + 2;
            const std::size_t colon = line.find(": ");
            if (colon == std::string::npos) continue;
            const std::string name = toLowerAscii(line.substr(0, colon));
            const std::string value = line.substr(colon + 2);
            if (name == "content-disposition") {
                parseContentDisposition(value, part.headers);
            }
            part.headers[name] = value;
        }

        const std::size_t bodyStart = headersEndIndex + 4;
        // The body runs to contentEnd; the CRLF before the next boundary was
        // already excluded. (The reference implementation strips two extra
        // body bytes here, corrupting binary payloads; the standard framing is
        // kept instead.)
        if (partData.size() >= bodyStart) {
            part.body.assign(partData.begin() + bodyStart, partData.end());
        }
        parts.push_back(std::move(part));
    };

    while (true) {
        std::size_t contentStart = boundaryStart + boundaryBytes.size();
        if (contentStart + 1 < data.size() && data[contentStart] == '-' && data[contentStart + 1] == '-') {
            break; // closing delimiter
        }
        if (contentStart + 1 < data.size() && data[contentStart] == '\r' && data[contentStart + 1] == '\n') {
            contentStart += 2;
        }

        std::size_t nextBoundary;
        findBytes(data, boundaryBytes, contentStart, nextBoundary, found);
        if (!found) {
            emitPart(contentStart, data.size());
            break;
        }
        // Strip the delimiter that precedes the boundary match: a normal
        // boundary is preceded by CRLF, the closing one by CRLF + "--".
        std::size_t contentEnd = nextBoundary;
        if (nextBoundary >= 2 && data[nextBoundary - 2] == '-' && data[nextBoundary - 1] == '-') {
            contentEnd = nextBoundary - 2;
        }
        if (contentEnd >= 2 && data[contentEnd - 2] == '\r' && data[contentEnd - 1] == '\n') {
            contentEnd -= 2;
        }
        emitPart(contentStart, contentEnd);
        boundaryStart = nextBoundary;
    }

    return parts;
}

std::string scalarFromJson(const json::Value& value) {
    switch (value.type) {
        case json::Type::String:
            return value.string;
        case json::Type::Number:
            if (value.number == static_cast<double>(static_cast<long long>(value.number))) {
                return std::to_string(static_cast<long long>(value.number));
            }
            {
                char buffer[32];
                std::snprintf(buffer, sizeof(buffer), "%g", value.number);
                return buffer;
            }
        case json::Type::Boolean:
            return value.boolean ? "true" : "false";
        default:
            return "";
    }
}

} // namespace

std::string decodeURIComponentValue(const std::string& value) {
    std::string result;
    result.reserve(value.size());
    for (std::size_t index = 0; index < value.size(); ++index) {
        const char character = value[index];
        if (character == '+') {
            result.push_back(' ');
        } else if (character == '%' && index + 2 < value.size()) {
            const int high = hexValue(value[index + 1]);
            const int low = hexValue(value[index + 2]);
            if (high >= 0 && low >= 0) {
                result.push_back(static_cast<char>((high << 4) | low));
                index += 2;
            } else {
                result.push_back(character);
            }
        } else {
            result.push_back(character);
        }
    }
    return result;
}

FormData::Kind classifyContentType(const std::string& contentType) {
    const std::string lower = toLowerAscii(contentType);
    if (lower.find("application/json") != std::string::npos) return FormData::Kind::Json;
    if (lower.find("application/x-www-form-urlencoded") != std::string::npos) return FormData::Kind::UrlEncoded;
    if (lower.find("multipart/form-data") != std::string::npos) return FormData::Kind::Multipart;
    return FormData::Kind::Unsupported;
}

FormData parseFormData(const std::string& contentType, const std::vector<uint8_t>& decrypted) {
    FormData form;
    form.raw = decrypted;
    form.kind = classifyContentType(contentType);

    switch (form.kind) {
        case FormData::Kind::Json: {
            const std::string text = toString(decrypted);
            if (text.empty()) throw std::invalid_argument("empty JSON body");
            json::Value parsed = json::parse(text);
            if (parsed.type == json::Type::Object) {
                for (const auto& entry : parsed.object) {
                    form.fields[entry.first] = scalarFromJson(entry.second);
                }
            }
            form.rawJson = text;
            break;
        }
        case FormData::Kind::UrlEncoded: {
            const std::string text = toString(decrypted);
            if (text.empty()) throw std::invalid_argument("empty urlencoded body");
            std::size_t position = 0;
            while (position <= text.size()) {
                std::size_t ampersand = text.find('&', position);
                if (ampersand == std::string::npos) ampersand = text.size();
                const std::string pair = text.substr(position, ampersand - position);
                position = ampersand + 1;
                if (pair.empty()) continue;
                const std::size_t equals = pair.find('=');
                if (equals == std::string::npos) {
                    form.fields[decodeURIComponentValue(pair)] = "";
                    continue;
                }
                form.fields[decodeURIComponentValue(pair.substr(0, equals))] =
                    decodeURIComponentValue(pair.substr(equals + 1));
            }
            break;
        }
        case FormData::Kind::Multipart: {
            const std::size_t boundaryPosition = contentType.find("boundary=");
            if (boundaryPosition == std::string::npos) {
                throw std::invalid_argument("Boundary not found for multipart form data");
            }
            std::string boundary = contentType.substr(boundaryPosition + strlen("boundary="));
            while (!boundary.empty() && boundary.front() == '"') boundary.erase(boundary.begin());
            while (!boundary.empty() && boundary.back() == '"') boundary.pop_back();
            const std::size_t semicolon = boundary.find(';');
            if (semicolon != std::string::npos) boundary = boundary.substr(0, semicolon);
            form.parts = parseMultipart(decrypted, boundary);
            for (const FormPart& part : form.parts) {
                auto field = part.headers.find("name");
                if (field != part.headers.end()) {
                    form.fields[field->second] = toString(part.body);
                }
            }
            break;
        }
        case FormData::Kind::Unsupported:
        default:
            throw std::invalid_argument("Unsupported content type");
    }

    return form;
}

RawDataFields extractRawData(const std::vector<uint8_t>& raw) {
    // The reference splits the buffer as UTF-8 text; form keys are ASCII so the
    // string offsets equal byte offsets.
    const std::string utf8 = toString(raw);
    RawDataFields result;

    std::size_t position = 0;
    while (position < utf8.size()) {
        std::size_t ampersand = utf8.find('&', position);
        if (ampersand == std::string::npos) ampersand = utf8.size();
        const std::string pair = utf8.substr(position, ampersand - position);
        position = ampersand + 1;

        const std::size_t equals = pair.find('=');
        if (equals == std::string::npos) continue;
        const std::string key = pair.substr(0, equals);

        if (key == "data") {
            // Binary value: starts right after this pair's "data=" and runs to
            // the end of the buffer. Buffer.byteLength of the ASCII prefix
            // equals its length, so the string offset is used directly.
            const std::size_t dataValueIndex = utf8.find(pair) + key.size() + 1;
            if (dataValueIndex != std::string::npos && dataValueIndex <= raw.size()) {
                result.hasBinaryData = true;
                result.dataBytes.assign(raw.begin() + static_cast<std::ptrdiff_t>(dataValueIndex), raw.end());
            }
            break;
        }
        result.fields[key] = decodeURIComponentValue(pair.substr(equals + 1));
    }

    return result;
}

} // namespace lso
