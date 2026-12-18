// End-to-end integration test: boots the embedded runtime + HTTP server with
// the real route table, then talks to it over real sockets exactly like the
// game does (ros user-agent, RC4 bodies, ROS session tickets).

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "lso/b64.hpp"
#include "lso/httpserver.hpp"
#include "lso/json.hpp"
#include "lso/localauth.hpp"
#include "lso/paths.hpp"
#include "lso/rc4codec.hpp"
#include "lso/router.hpp"
#include "lso/runtime.hpp"
#include "lso/useragent.hpp"

#if defined(_WIN32) && !defined(__ORBIS__)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

int failures = 0;

void CHECK(bool condition, int line) {
    if (!condition) {
        std::fprintf(stderr, "[FAIL] server_test line %d\n", line);
        std::fflush(stderr);
        ++failures;
    }
}

std::string httpCall(int port, const std::string& method, const std::string& path,
                     const std::string& contentType, const std::string& body,
                     const std::vector<std::pair<std::string, std::string>>& extraHeaders,
                     int& outStatus) {
#if defined(_WIN32) && !defined(__ORBIS__)
    WSADATA data;
    WSAStartup(MAKEWORD(2, 2), &data);
#endif
    const int fd = static_cast<int>(
        socket(AF_INET, SOCK_STREAM, 0));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<unsigned short>(port));
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        outStatus = -1;
#if defined(_WIN32) && !defined(__ORBIS__)
        closesocket(static_cast<SOCKET>(fd));
#else
        close(fd);
#endif
        return "";
    }

    std::string request = method + " " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\n";
    if (!contentType.empty()) {
        request += "Content-Type: " + contentType + "\r\n";
    }
    for (const auto& header : extraHeaders) {
        request += header.first + ": " + header.second + "\r\n";
    }
    if (!body.empty()) {
        request += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    }
    request += "Connection: close\r\n\r\n";
    request += body;
    send(fd, request.data(), static_cast<int>(request.size()), 0);

    std::string response;
    char buffer[8192];
    int received = 0;
    while ((received = static_cast<int>(recv(fd, buffer, sizeof(buffer), 0))) > 0) {
        response.append(buffer, static_cast<std::size_t>(received));
    }
#if defined(_WIN32) && !defined(__ORBIS__)
    closesocket(static_cast<SOCKET>(fd));
#else
    close(fd);
#endif

    const std::size_t separator = response.find("\r\n\r\n");
    std::string head = separator == std::string::npos ? response : response.substr(0, separator);
    outStatus = 0;
    if (head.rfind("HTTP/1.1 ", 0) == 0) {
        outStatus = std::atoi(head.substr(9, head.find(' ', 9) - 9).c_str());
    }
    return separator == std::string::npos ? "" : response.substr(separator + 4);
}

std::string jsonField(const std::string& jsonText, const std::string& key) {
    try {
        const lso::json::Value parsed = lso::json::parse(jsonText);
        const lso::json::Value* value = parsed.find(key);
        if (value && value->type == lso::json::Type::String) return value->string;
        std::fprintf(stderr, "[srv] jsonField miss: type=%d\n", static_cast<int>(parsed.type));
        std::fflush(stderr);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "[srv] jsonField parse error: %s\n", error.what());
        std::fflush(stderr);
    }
    return "";
}

std::string bytesText(const std::vector<uint8_t>& bytes) {
    return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

std::string xmlTag(const std::string& xml, const std::string& tag) {    const std::string open = "<" + tag + ">";
    const std::size_t start = xml.find(open);
    if (start == std::string::npos) return "";
    const std::size_t valueStart = start + open.size();
    const std::size_t valueEnd = xml.find("</" + tag + ">", valueStart);
    if (valueEnd == std::string::npos) return "";
    return xml.substr(valueStart, valueEnd - valueStart);
}

// The game's user-agent for PS4 logins.
std::string gameUserAgent() {
    const std::string kvp = "e=1,t=gta5,p=PS4,v=33,s=0,a=0";
    const uint8_t prefix[4] = {0x11, 0x22, 0x33, 0x44};
    std::vector<uint8_t> payload(kvp.begin(), kvp.end());
    for (std::size_t index = 0; index < payload.size(); ++index) {
        payload[index] ^= prefix[index % 4];
    }
    std::vector<uint8_t> encoded(prefix, prefix + 4);
    encoded.insert(encoded.end(), payload.begin(), payload.end());
    return "ros " + lso::base64Encode(encoded);
}

} // namespace

int main() {
    // Boot the runtime in an isolated root (fresh every run).
    std::error_code fsError;
    std::filesystem::remove_all("test-server-root", fsError);
    lso::paths::setRoot("test-server-root");
    lso::runtime::config().consoleId = "integration-console";
    CHECK(lso::runtime::init(), __LINE__);
    std::string userId;
    CHECK(lso::runtime::ensureLocalUser(userId), __LINE__);
    CHECK(!userId.empty(), __LINE__);

    lso::http::Server server;
    const int port = server.start("127.0.0.1", 0, lso::router::routeHandler());
    CHECK(port > 0, __LINE__);
    CHECK(server.running(), __LINE__);

    // 1. healthz
    {
        int status = 0;
        const std::string body = httpCall(port, "GET", "/healthz", "", "", {}, status);
        CHECK(status == 200, __LINE__);
        CHECK(body.find("\"status\":\"ok\"") != std::string::npos, __LINE__);
    }

    // 2. enroll
    std::string credentialToken;
    {
        int status = 0;
        const std::string body = httpCall(port, "POST", "/api/v1/auth/enroll", "application/json",
                                          "{\"consoleId\":\"integration-console\",\"gameVersion\":\"1.57\"}", {}, status);
        std::fprintf(stderr, "[srv] enroll status=%d\n", status);
        std::fflush(stderr);
        CHECK(status == 200, __LINE__);
        credentialToken = jsonField(body, "credentialToken");
        CHECK(!credentialToken.empty(), __LINE__);
    }

    // 3. login -> one-time auth code
    std::string authCode;
    {
        int status = 0;
        const std::string body = httpCall(
            port, "POST", "/api/v1/auth/login", "application/json",
            "{\"consoleId\":\"integration-console\",\"credentialToken\":\"" + credentialToken +
                "\",\"gameVersion\":\"1.57\"}",
            {}, status);
        CHECK(status == 200, __LINE__);
        authCode = jsonField(body, "authCode");
        CHECK(!authCode.empty(), __LINE__);
    }

    // 4. CreateTicketNp3 with the RC4-encrypted login body (no session key yet).
    std::string sessionTicket;
    std::string sessionKey;
    std::string ticketToken;
    {
        const std::string plaintext =
            "issuerId=integration-console&authCode=" + authCode + "&gameVersion=1.57";
        const std::vector<uint8_t> wire = lso::rc4codec::encryptRequestMessage(
            std::vector<uint8_t>(plaintext.begin(), plaintext.end()), "", "PS4");

        int status = 0;
        const std::string wireResponse = httpCall(
            port, "POST", "/gta5/11/gameservices/auth.asmx/CreateTicketNp3",
            "application/x-www-form-urlencoded",
            std::string(wire.begin(), wire.end()),
            {{"User-Agent", gameUserAgent()}, {"x-lso-build", "1.57"}},
            status);
        std::fprintf(stderr, "[srv] np3 status=%d\n", status);
        std::fflush(stderr);
        CHECK(status == 200, __LINE__);
        // The encrypted middleware RC4-wraps the ticket response even without
        // a session key (reference behavior); decrypt the response envelope
        // and skip the 4-byte block-size field.
        const std::vector<uint8_t> decrypted = lso::rc4codec::decryptResponseMessage(
            std::vector<uint8_t>(wireResponse.begin(), wireResponse.end()), "", "PS4");
        const std::string response = decrypted.size() > 4
                                         ? bytesText(std::vector<uint8_t>(decrypted.begin() + 4, decrypted.end()))
                                         : std::string();
        CHECK(response.find("<Result>") != std::string::npos, __LINE__);
        CHECK(response.find("<RockstarId>") != std::string::npos, __LINE__);
        CHECK(response.find("<UseNpAccountIds>true</UseNpAccountIds>") != std::string::npos, __LINE__);
        ticketToken = xmlTag(response, "Ticket");
        sessionTicket = xmlTag(response, "SessionTicket");
        sessionKey = xmlTag(response, "SessionKey");
        CHECK(!ticketToken.empty(), __LINE__);
        CHECK(!sessionTicket.empty(), __LINE__);
        CHECK(!sessionKey.empty(), __LINE__);
    }

    // 5. The issued session resolves and the RC4 request codec round-trips with
    // the new session key.
    {
        const lso::runtime::ResolvedSession resolved = lso::runtime::resolveSession(sessionTicket);
        CHECK(resolved.ok, __LINE__);
        CHECK(resolved.sessionKey == sessionKey, __LINE__);
        CHECK(!resolved.rockstarId.empty(), __LINE__);
    }

    // 6. Encrypted POST with the session key round-trips through the codec.
    {
        const std::string plaintext = "issuerId=integration-console&authCode=stale&gameVersion=1.57";
        const std::vector<uint8_t> requestWire = lso::rc4codec::encryptRequestMessage(
            std::vector<uint8_t>(plaintext.begin(), plaintext.end()), sessionKey, "PS4");
        // Server decrypts with the resolved session key; the stale code yields
        // 404 but proves the encrypted path works end to end.
        int status = 0;
        const std::string response = httpCall(
            port, "POST", "/gta5/11/gameservices/auth.asmx/CreateTicketNp4",
            "application/x-www-form-urlencoded",
            std::string(requestWire.begin(), requestWire.end()),
            {{"User-Agent", gameUserAgent()},
             {"ros-sessionticket", sessionTicket},
             {"x-lso-build", "1.57"}},
            status);
        CHECK(status == 404, __LINE__);
    }

    // 7. Offline path: a pre-auth CreateTicketNp3 whose auth code field is
    // EMPTY (the game buffer the RE-blocked injection hook cannot fill)
    // must still receive a ticket for the provisioned local console —
    // the loopback-only server auto-issues it. The encrypted no-key
    // envelope differs from step 4 only in the empty code field.
    {
        const std::string plaintext = "issuerId=integration-console&authCode=&gameVersion=1.57";
        const std::vector<uint8_t> wire = lso::rc4codec::encryptRequestMessage(
            std::vector<uint8_t>(plaintext.begin(), plaintext.end()), "", "PS4");

        int status = 0;
        const std::string wireResponse = httpCall(
            port, "POST", "/gta5/11/gameservices/auth.asmx/CreateTicketNp3",
            "application/x-www-form-urlencoded",
            std::string(wire.begin(), wire.end()),
            {{"User-Agent", gameUserAgent()}, {"x-lso-build", "1.57"}},
            status);
        CHECK(status == 200, __LINE__);
        const std::vector<uint8_t> decrypted = lso::rc4codec::decryptResponseMessage(
            std::vector<uint8_t>(wireResponse.begin(), wireResponse.end()), "", "PS4");
        const std::string response = decrypted.size() > 4
                                         ? bytesText(std::vector<uint8_t>(decrypted.begin() + 4, decrypted.end()))
                                         : std::string();
        CHECK(response.find("<Result>") != std::string::npos, __LINE__);
        CHECK(!xmlTag(response, "SessionTicket").empty(), __LINE__);
    }

    server.stop();
    CHECK(!server.running(), __LINE__);

    if (failures == 0) {
        std::fprintf(stderr, "server_test: all checks passed\n");
        return 0;
    }
    return 1;
}
