#include "lso/ps4.hpp"

#include <cctype>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <string>

#include "lso/json.hpp"

#if defined(__ORBIS__)
#include <orbis/libkernel.h>
#endif

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

namespace lso::ps4 {

namespace {

std::string jsonEscape(const std::string& value) {
    std::string result;
    result.reserve(value.size());
    for (char character : value) {
        switch (character) {
            case '"': result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\n': result += "\\n"; break;
            case '\r': result += "\\r"; break;
            case '\t': result += "\\t"; break;
            default: result.push_back(character); break;
        }
    }
    return result;
}

int connectTcp(const std::string& host, uint16_t port) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* result = nullptr;
    const std::string service = std::to_string(port);
    if (getaddrinfo(host.c_str(), service.c_str(), &hints, &result) != 0 || !result) {
        return -1;
    }

    int fd = -1;
    for (addrinfo* entry = result; entry; entry = entry->ai_next) {
        fd = socket(entry->ai_family, entry->ai_socktype, entry->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, entry->ai_addr, entry->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }

    freeaddrinfo(result);
    return fd;
}

std::string lower(std::string value) {
    for (char& character : value) {
        character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
    }
    return value;
}

std::string decodeChunked(const std::string& body) {
    std::string decoded;
    std::size_t position = 0;

    while (position < body.size()) {
        const std::size_t lineEnd = body.find("\r\n", position);
        if (lineEnd == std::string::npos) break;

        std::string sizeLine = body.substr(position, lineEnd - position);
        const std::size_t extension = sizeLine.find(';');
        if (extension != std::string::npos) sizeLine = sizeLine.substr(0, extension);

        char* end = nullptr;
        const unsigned long chunkSize = std::strtoul(sizeLine.c_str(), &end, 16);
        if (end == sizeLine.c_str() || chunkSize == 0) break;

        position = lineEnd + 2;
        if (position + chunkSize > body.size()) {
            decoded.append(body, position, body.size() - position);
            break;
        }

        decoded.append(body, position, chunkSize);
        position += chunkSize;
        if (body.compare(position, 2, "\r\n") == 0) position += 2;
    }

    return decoded;
}

std::string extractResponseBody(const std::string& response) {
    const std::size_t headerEnd = response.find("\r\n\r\n");
    if (headerEnd == std::string::npos) {
        log("auth HTTP response has no header terminator");
        return "";
    }

    const std::string headers = lower(response.substr(0, headerEnd));
    std::string body = response.substr(headerEnd + 4);

    if (headers.find("transfer-encoding: chunked") != std::string::npos) {
        return decodeChunked(body);
    }

    const std::size_t lengthHeader = headers.find("content-length:");
    if (lengthHeader != std::string::npos) {
        const std::size_t lengthEnd = headers.find("\r\n", lengthHeader);
        const std::string value = headers.substr(
            lengthHeader + 15,
            lengthEnd == std::string::npos ? std::string::npos : lengthEnd - (lengthHeader + 15)
        );
        try {
            const std::size_t length = std::stoul(value);
            if (length <= body.size()) body.resize(length);
        } catch (...) {
            // keep the full body when Content-Length is malformed
        }
    }

    return body;
}

std::string httpPost(const std::string& host, uint16_t port, const std::string& path, const std::string& body) {
    const int fd = connectTcp(host, port);
    if (fd < 0) {
        log("auth HTTP connect failed");
        return "";
    }

    const std::string request =
        "POST " + path + " HTTP/1.1\r\n" +
        "Host: " + host + "\r\n" +
        "Content-Type: application/json\r\n" +
        "Content-Length: " + std::to_string(body.size()) + "\r\n" +
        "Connection: close\r\n\r\n" +
        body;

    std::size_t sent = 0;
    while (sent < request.size()) {
        const ssize_t written = send(fd, request.data() + sent, request.size() - sent, 0);
        if (written <= 0) {
            close(fd);
            log("auth HTTP send failed");
            return "";
        }
        sent += static_cast<std::size_t>(written);
    }

    std::string response;
    char buffer[2048];
    while (true) {
        const ssize_t received = recv(fd, buffer, sizeof(buffer), 0);
        if (received <= 0) break;
        response.append(buffer, static_cast<std::size_t>(received));
    }
    close(fd);

    return extractResponseBody(response);
}

} // namespace

std::string requestAuthCode(
    const std::string& serverHost,
    uint16_t serverPort,
    const std::string& consoleId,
    const std::string& credentialToken,
    const std::string& appVersion
) {
    if (consoleId.empty() || credentialToken.empty()) {
        log("auth skipped: console id or device credential is missing");
        return "";
    }

    const std::string body =
        "{\"consoleId\":\"" + jsonEscape(consoleId) + "\"," +
        "\"credentialToken\":\"" + jsonEscape(credentialToken) + "\"," +
        "\"gameVersion\":\"" + jsonEscape(appVersion) + "\"}";

    const std::string response = httpPost(serverHost, serverPort, "/api/v1/auth/login", body);
    if (response.empty()) return "";

    try {
        const json::Value root = json::parse(response);
        if (const std::string* status = root.getString("status"); !status || *status != "ok") {
            const std::string* code = root.getString("code");
            log("auth rejected: " + (code ? *code : "unknown"));
            return "";
        }
        const std::string* authCode = root.getString("authCode");
        return authCode ? *authCode : "";
    } catch (const std::exception& error) {
        log(std::string("auth response parse error: ") + error.what());
        return "";
    }
}

bool installAuthInjectionHook(const std::string& authCode) {
    if (authCode.empty()) return false;

    // The old plugin hooks the game's login path. The exact function and
    // calling convention still have to be recovered from the target eboot.
    log("auth code acquired; game-side injection hook is not configured yet");
    return false;
}

} // namespace lso::ps4
