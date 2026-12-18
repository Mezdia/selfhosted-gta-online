// Full ROS surface integration test: boots the runtime + server, logs in, and
// exercises stats, tunables, matchmaking, and saves over real sockets with the
// encrypted middleware in the loop.

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "lso/b64.hpp"
#include "lso/httpserver.hpp"
#include "lso/json.hpp"
#include "lso/paths.hpp"
#include "lso/rc4codec.hpp"
#include "lso/router.hpp"
#include "lso/runtime.hpp"
#include "lso/statscodec.hpp"
#include "lso/useragent.hpp"

#include <sqlite3.h>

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
        std::fprintf(stderr, "[FAIL] endpoint_test line %d\n", line);
        std::fflush(stderr);
        ++failures;
    }
}

std::string bytesText(const std::vector<uint8_t>& bytes) {
    return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

std::string httpCall(int port, const std::string& method, const std::string& path,
                     const std::string& contentType, const std::string& body,
                     const std::vector<std::pair<std::string, std::string>>& extraHeaders,
                     int& outStatus) {
#if defined(_WIN32) && !defined(__ORBIS__)
    WSADATA data;
    WSAStartup(MAKEWORD(2, 2), &data);
#endif
    const int fd = static_cast<int>(socket(AF_INET, SOCK_STREAM, 0));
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
    char buffer[16384];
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
    outStatus = 0;
    if (response.rfind("HTTP/1.1 ", 0) == 0) {
        const std::size_t space = response.find(' ', 9);
        outStatus = std::atoi(response.substr(9, space - 9).c_str());
    }
    return separator == std::string::npos ? "" : response.substr(separator + 4);
}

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

// Logs in through the local auth surface and returns session material.
struct GameSession {
    std::string sessionTicket;
    std::string sessionKey;
    std::string ticket;
    std::string rockstarId;
};

bool loginSession(int port, GameSession& out) {
    int status = 0;
    const std::string enrolled = httpCall(port, "POST", "/api/v1/auth/enroll", "application/json",
                                          "{\"consoleId\":\"endpoint-console\",\"gameVersion\":\"1.57\"}", {}, status);
    if (status != 200) return false;
    std::string credentialToken;
    try {
        const lso::json::Value parsed = lso::json::parse(enrolled);
        const lso::json::Value* value = parsed.find("credentialToken");
        if (value) credentialToken = value->string;
    } catch (...) {
        return false;
    }
    if (credentialToken.empty()) return false;

    const std::string loginBody =
        "{\"consoleId\":\"endpoint-console\",\"credentialToken\":\"" + credentialToken +
        "\",\"gameVersion\":\"1.57\"}";
    const std::string loggedIn = httpCall(port, "POST", "/api/v1/auth/login", "application/json",
                                          loginBody, {}, status);
    if (status != 200) return false;
    std::string authCode;
    try {
        const lso::json::Value parsed = lso::json::parse(loggedIn);
        const lso::json::Value* value = parsed.find("authCode");
        if (value) authCode = value->string;
    } catch (...) {
        return false;
    }
    if (authCode.empty()) return false;

    const std::string plaintext =
        "issuerId=endpoint-console&authCode=" + authCode + "&gameVersion=1.57";
    const std::vector<uint8_t> wire = lso::rc4codec::encryptRequestMessage(
        std::vector<uint8_t>(plaintext.begin(), plaintext.end()), "", "PS4");
    const std::string wireResponse = httpCall(
        port, "POST", "/gta5/11/gameservices/auth.asmx/CreateTicketNp3",
        "application/x-www-form-urlencoded", std::string(wire.begin(), wire.end()),
        {{"User-Agent", gameUserAgent()}, {"x-lso-build", "1.57"}}, status);
    if (status != 200) return false;

    const std::vector<uint8_t> decrypted = lso::rc4codec::decryptResponseMessage(
        std::vector<uint8_t>(wireResponse.begin(), wireResponse.end()), "", "PS4");
    if (decrypted.size() <= 4) return false;
    const std::string xml = bytesText(std::vector<uint8_t>(decrypted.begin() + 4, decrypted.end()));

    auto tag = [&xml](const std::string& name) {
        const std::string open = "<" + name + ">";
        const std::size_t start = xml.find(open);
        if (start == std::string::npos) return std::string();
        const std::size_t valueEnd = xml.find("</" + name + ">", start + open.size());
        if (valueEnd == std::string::npos) return std::string();
        return xml.substr(start + open.size(), valueEnd - start - open.size());
    };
    out.ticket = tag("Ticket");
    out.sessionTicket = tag("SessionTicket");
    out.sessionKey = tag("SessionKey");
    out.rockstarId = tag("RockstarId");
    return !out.sessionTicket.empty() && !out.sessionKey.empty();
}

// Sends an encrypted POST and returns the decrypted plaintext.
std::string encryptedPost(int port, const std::string& path, const GameSession& session,
                          const std::string& plaintext, int& outStatus) {
    const std::vector<uint8_t> wire = lso::rc4codec::encryptRequestMessage(
        std::vector<uint8_t>(plaintext.begin(), plaintext.end()), session.sessionKey, "PS4");
    const std::string wireResponse = httpCall(
        port, "POST", path, "application/x-www-form-urlencoded",
        std::string(wire.begin(), wire.end()),
        {{"User-Agent", gameUserAgent()},
         {"ros-sessionticket", session.sessionTicket},
         {"x-lso-build", "1.57"}},
        outStatus);
    if (outStatus != 200) {
        std::fprintf(stderr, "[ep] POST %s -> %d\n", path.c_str(), outStatus);
        std::fflush(stderr);
        return "";
    }
    const std::vector<uint8_t> decrypted = lso::rc4codec::decryptResponseMessage(
        std::vector<uint8_t>(wireResponse.begin(), wireResponse.end()), session.sessionKey, "PS4");
    if (decrypted.size() <= 4) return "";
    return bytesText(std::vector<uint8_t>(decrypted.begin() + 4, decrypted.end()));
}

std::string encryptedGet(int port, const std::string& path, const GameSession& session, int& outStatus) {
    const std::string wireResponse = httpCall(
        port, "GET", path, "", "",
        {{"User-Agent", gameUserAgent()},
         {"ros-sessionticket", session.sessionTicket},
         {"x-lso-build", "1.57"}},
        outStatus);
    if (outStatus != 200) {
        std::fprintf(stderr, "[ep] GET %s -> %d\n", path.c_str(), outStatus);
        std::fflush(stderr);
        return "";
    }
    const std::vector<uint8_t> decrypted = lso::rc4codec::decryptResponseMessage(
        std::vector<uint8_t>(wireResponse.begin(), wireResponse.end()), session.sessionKey, "PS4");
    if (decrypted.size() <= 4) return "";
    return bytesText(std::vector<uint8_t>(decrypted.begin() + 4, decrypted.end()));
}

} // namespace

int main() {
    std::error_code fsError;
    std::filesystem::remove_all("test-endpoint-root", fsError);
    lso::paths::setRoot("test-endpoint-root");
    lso::runtime::config().consoleId = "endpoint-console";
    lso::paths::ensureDirs(); // content dirs must exist before writes

    // Content must exist BEFORE runtime::init() so the seed picks it up.
    {
        FILE* file = fopen((lso::paths::staticDir() + "/tunables02192026.bin").c_str(), "wb");
        if (file) {
            fputs("ENDPOINT-TEST-TUNABLES", file);
            fclose(file);
        }
        file = fopen((lso::paths::staticDir() + "/check.json").c_str(), "wb");
        if (file) {
            fputs("{}", file);
            fclose(file);
        }
        // Seed the stat registry with the EULA record plus the six stats the
        // WriteStats parity payload carries.
        const char* seedLines =
            "eyJOYW1lIjoiQUNDRVBURURfRVVMQV9WRVJTSU9OIiwiSGFzaCI6IjI1Mjc1NzM4MiIsIlR5cGUiOjYsIlJhd1R5cGUiOiJ1MTYiLCJDYXRlZ29yeSI6MCwiR3JvdXAiOjgsIkRpcnR5IjpmYWxzZSwiSXNPbmxpbmVEYXRhIjpmYWxzZSwiSXNQcm9maWxlU3RhdCI6dHJ1ZSwiSXNDb21tdW5pdHlTdGF0IjpmYWxzZSwiU2VydmVyQXV0aG9yaXRhdGl2ZSI6ZmFsc2UsIkRpcnR5SW5UaGlzU2Vzc2lvbiI6ZmFsc2UsIkRvd25sb2FkUHJpb3JpdHkiOjAsIkZsdXNoUHJpb3JpdHkiOjAsIlJlYWRGb3JSZW1vdGVQbGF5ZXJzIjpmYWxzZSwiSXNDaGFyYWN0ZXJTdGF0IjpmYWxzZSwiSXNQbGF5ZXJTdGF0Ijp0cnVlLCJUcmlnZ2VyRXZlbnRWYWx1ZUNoYW5nZWQiOmZhbHNlLCJJc1Byb2ZpbGVTZXR0aW5nIjpmYWxzZSwiQmxvY2tSZXNldCI6ZmFsc2UsIkJsb2NrUHJvZmlsZVN0YXRGbHVzaCI6ZmFsc2UsIlBsYXllckludmVudG9yeSI6ZmFsc2UsIklzTm9TYXZlU3RhdCI6ZmFsc2UsIkFsd2F5c0ZsdXNoIjpmYWxzZX0=\n"
            "eyJOYW1lIjoiX1NhdmVNcFRpbWVzdGFtcF8wIiwiSGFzaCI6IjEzMTQwNjkyMDgiLCJUeXBlIjoyMCwiUmF3VHlwZSI6InUzMiIsIkNhdGVnb3J5IjowLCJHcm91cCI6OCwiRGlydHkiOmZhbHNlLCJJc09ubGluZURhdGEiOmZhbHNlLCJJc1Byb2ZpbGVTdGF0Ijp0cnVlLCJJc0NvbW11bml0eVN0YXQiOmZhbHNlLCJTZXJ2ZXJBdXRob3JpdGF0aXZlIjpmYWxzZSwiRGlydHlJblRoaXNTZXNzaW9uIjpmYWxzZSwiRG93bmxvYWRQcmlvcml0eSI6MCwiRmx1c2hQcmlvcml0eSI6MCwiUmVhZEZvclJlbW90ZVBsYXllcnMiOmZhbHNlLCJJc0NoYXJhY3RlclN0YXQiOmZhbHNlLCJJc1BsYXllclN0YXQiOnRydWUsIlRyaWdnZXJFdmVudFZhbHVlQ2hhbmdlZCI6ZmFsc2UsIklzUHJvZmlsZVNldHRpbmciOmZhbHNlLCJCbG9ja1Jlc2V0IjpmYWxzZSwiQmxvY2tQcm9maWxlU3RhdEZsdXNoIjpmYWxzZSwiUGxheWVySW52ZW50b3J5IjpmYWxzZSwiSXNOb1NhdmVTdGF0IjpmYWxzZSwiQWx3YXlzRmx1c2giOmZhbHNlfQ==\n"
            "eyJOYW1lIjoiTVBfUExBWUVSX0NBU0hfVEVTVCIsIkhhc2giOiIyMTcyNzIyODEzIiwiVHlwZSI6MSwiUmF3VHlwZSI6ImkzMiIsIkNhdGVnb3J5IjowLCJHcm91cCI6OCwiRGlydHkiOmZhbHNlLCJJc09ubGluZURhdGEiOmZhbHNlLCJJc1Byb2ZpbGVTdGF0Ijp0cnVlLCJJc0NvbW11bml0eVN0YXQiOmZhbHNlLCJTZXJ2ZXJBdXRob3JpdGF0aXZlIjpmYWxzZSwiRGlydHlJblRoaXNTZXNzaW9uIjpmYWxzZSwiRG93bmxvYWRQcmlvcml0eSI6MCwiRmx1c2hQcmlvcml0eSI6MCwiUmVhZEZvclJlbW90ZVBsYXllcnMiOmZhbHNlLCJJc0NoYXJhY3RlclN0YXQiOmZhbHNlLCJJc1BsYXllclN0YXQiOnRydWUsIlRyaWdnZXJFdmVudFZhbHVlQ2hhbmdlZCI6ZmFsc2UsIklzUHJvZmlsZVNldHRpbmciOmZhbHNlLCJCbG9ja1Jlc2V0IjpmYWxzZSwiQmxvY2tQcm9maWxlU3RhdEZsdXNoIjpmYWxzZSwiUGxheWVySW52ZW50b3J5IjpmYWxzZSwiSXNOb1NhdmVTdGF0IjpmYWxzZSwiQWx3YXlzRmx1c2giOmZhbHNlfQ==\n"
            "eyJOYW1lIjoiTVBfVEVTVF9BIiwiSGFzaCI6IjY0ODYyNTIzMiIsIlR5cGUiOjEsIlJhd1R5cGUiOiJpMzIiLCJDYXRlZ29yeSI6MCwiR3JvdXAiOjgsIkRpcnR5IjpmYWxzZSwiSXNPbmxpbmVEYXRhIjpmYWxzZSwiSXNQcm9maWxlU3RhdCI6dHJ1ZSwiSXNDb21tdW5pdHlTdGF0IjpmYWxzZSwiU2VydmVyQXV0aG9yaXRhdGl2ZSI6ZmFsc2UsIkRpcnR5SW5UaGlzU2Vzc2lvbiI6ZmFsc2UsIkRvd25sb2FkUHJpb3JpdHkiOjAsIkZsdXNoUHJpb3JpdHkiOjAsIlJlYWRGb3JSZW1vdGVQbGF5ZXJzIjpmYWxzZSwiSXNDaGFyYWN0ZXJTdGF0IjpmYWxzZSwiSXNQbGF5ZXJTdGF0Ijp0cnVlLCJUcmlnZ2VyRXZlbnRWYWx1ZUNoYW5nZWQiOmZhbHNlLCJJc1Byb2ZpbGVTZXR0aW5nIjpmYWxzZSwiQmxvY2tSZXNldCI6ZmFsc2UsIkJsb2NrUHJvZmlsZVN0YXRGbHVzaCI6ZmFsc2UsIlBsYXllckludmVudG9yeSI6ZmFsc2UsIklzTm9TYXZlU3RhdCI6ZmFsc2UsIkFsd2F5c0ZsdXNoIjpmYWxzZX0=\n"
            "eyJOYW1lIjoiTVBfVEVTVF9JTlQ2NCIsIkhhc2giOiI0NTIzNjY0ODIiLCJUeXBlIjoyNiwiUmF3VHlwZSI6Imk2NCIsIkNhdGVnb3J5IjowLCJHcm91cCI6OCwiRGlydHkiOmZhbHNlLCJJc09ubGluZURhdGEiOmZhbHNlLCJJc1Byb2ZpbGVTdGF0Ijp0cnVlLCJJc0NvbW11bml0eVN0YXQiOmZhbHNlLCJTZXJ2ZXJBdXRob3JpdGF0aXZlIjpmYWxzZSwiRGlydHlJblRoaXNTZXNzaW9uIjpmYWxzZSwiRG93bmxvYWRQcmlvcml0eSI6MCwiRmx1c2hQcmlvcml0eSI6MCwiUmVhZEZvclJlbW90ZVBsYXllcnMiOmZhbHNlLCJJc0NoYXJhY3RlclN0YXQiOmZhbHNlLCJJc1BsYXllclN0YXQiOnRydWUsIlRyaWdnZXJFdmVudFZhbHVlQ2hhbmdlZCI6ZmFsc2UsIklzUHJvZmlsZVNldHRpbmciOmZhbHNlLCJCbG9ja1Jlc2V0IjpmYWxzZSwiQmxvY2tQcm9maWxlU3RhdEZsdXNoIjpmYWxzZSwiUGxheWVySW52ZW50b3J5IjpmYWxzZSwiSXNOb1NhdmVTdGF0IjpmYWxzZSwiQWx3YXlzRmx1c2giOmZhbHNlfQ==\n"
            "eyJOYW1lIjoiTVBfVEVTVF9GTE9BVF9BIiwiSGFzaCI6IjI4MzQ5NTM4MjMiLCJUeXBlIjoyLCJSYXdUeXBlIjoiZjMyIiwiQ2F0ZWdvcnkiOjAsIkdyb3VwIjo4LCJEaXJ0eSI6ZmFsc2UsIklzT25saW5lRGF0YSI6ZmFsc2UsIklzUHJvZmlsZVN0YXQiOnRydWUsIklzQ29tbXVuaXR5U3RhdCI6ZmFsc2UsIlNlcnZlckF1dGhvcml0YXRpdmUiOmZhbHNlLCJEaXJ0eUluVGhpc1Nlc3Npb24iOmZhbHNlLCJEb3dubG9hZFByaW9yaXR5IjowLCJGbHVzaFByaW9yaXR5IjowLCJSZWFkRm9yUmVtb3RlUGxheWVycyI6ZmFsc2UsIklzQ2hhcmFjdGVyU3RhdCI6ZmFsc2UsIklzUGxheWVyU3RhdCI6dHJ1ZSwiVHJpZ2dlckV2ZW50VmFsdWVDaGFuZ2VkIjpmYWxzZSwiSXNQcm9maWxlU2V0dGluZyI6ZmFsc2UsIkJsb2NrUmVzZXQiOmZhbHNlLCJCbG9ja1Byb2ZpbGVTdGF0Rmx1c2giOmZhbHNlLCJQbGF5ZXJJbnZlbnRvcnkiOmZhbHNlLCJJc05vU2F2ZVN0YXQiOmZhbHNlLCJBbHdheXNGbHVzaCI6ZmFsc2V9\n"
            "eyJOYW1lIjoiTVBfVEVTVF9GTE9BVF9CIiwiSGFzaCI6IjE0MjY3NzE2MzYiLCJUeXBlIjoyLCJSYXdUeXBlIjoiZjMyIiwiQ2F0ZWdvcnkiOjAsIkdyb3VwIjo4LCJEaXJ0eSI6ZmFsc2UsIklzT25saW5lRGF0YSI6ZmFsc2UsIklzUHJvZmlsZVN0YXQiOnRydWUsIklzQ29tbXVuaXR5U3RhdCI6ZmFsc2UsIlNlcnZlckF1dGhvcml0YXRpdmUiOmZhbHNlLCJEaXJ0eUluVGhpc1Nlc3Npb24iOmZhbHNlLCJEb3dubG9hZFByaW9yaXR5IjowLCJGbHVzaFByaW9yaXR5IjowLCJSZWFkRm9yUmVtb3RlUGxheWVycyI6ZmFsc2UsIklzQ2hhcmFjdGVyU3RhdCI6ZmFsc2UsIklzUGxheWVyU3RhdCI6dHJ1ZSwiVHJpZ2dlckV2ZW50VmFsdWVDaGFuZ2VkIjpmYWxzZSwiSXNQcm9maWxlU2V0dGluZyI6ZmFsc2UsIkJsb2NrUmVzZXQiOmZhbHNlLCJCbG9ja1Byb2ZpbGVTdGF0Rmx1c2giOmZhbHNlLCJQbGF5ZXJJbnZlbnRvcnkiOmZhbHNlLCJJc05vU2F2ZVN0YXQiOmZhbHNlLCJBbHdheXNGbHVzaCI6ZmFsc2V9\n";
        file = fopen(lso::paths::statsSeedFile().c_str(), "wb");
        if (file) {
            fputs(seedLines, file);
            fclose(file);
        }
    }

    CHECK(lso::runtime::init(), __LINE__);

    lso::http::Server server;
    const int port = server.start("127.0.0.1", 0, lso::router::routeHandler());
    CHECK(port > 0, __LINE__);

    GameSession session;
    CHECK(loginSession(port, session), __LINE__);
    CHECK(!session.ticket.empty(), __LINE__);

    {
        sqlite3* db = lso::runtime::db();
        sqlite3_stmt* statement = nullptr;
        int64_t statCount = -1;
        if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM stat_lookup", -1, &statement, nullptr) == SQLITE_OK &&
            sqlite3_step(statement) == SQLITE_ROW) {
            statCount = sqlite3_column_int64(statement, 0);
        }
        if (statement) sqlite3_finalize(statement);
        FILE* seedFile = fopen(lso::paths::statsSeedFile().c_str(), "rb");
        if (seedFile) {
            fclose(seedFile);
        }
        std::fprintf(stderr, "[ep] stat_lookup rows=%lld\n", static_cast<long long>(statCount));
        std::fflush(stderr);
        CHECK(statCount == 7, __LINE__);
    }

    // --- ReadStatsByGroups: group 8 (stat definitions present in seed) ---
    {
        const std::string groupIds = lso::base64Encode(std::vector<uint8_t>{0, 0, 0, 8});
        const std::string plaintext = "groupIds=" + groupIds;
        int status = 0;
        const std::string xml = encryptedPost(
            port, "/gta5/11/gameservices/ProfileStats.asmx/ReadStatsByGroups", session, plaintext, status);
        CHECK(status == 200, __LINE__);
        CHECK(xml.find("ReadStatsByGroupsResponse") != std::string::npos, __LINE__);
        CHECK(xml.find("<Status>1</Status>") != std::string::npos, __LINE__);
        CHECK(xml.find("<Values>") != std::string::npos && xml.find("<Values>") + 8 < xml.find("</Values>"),
              __LINE__);
        // ACCEPTED_EULA_VERSION (hash 252757382, u16) must be among the values.
        const auto valuesStart = xml.find("<Values>") + 8;
        const auto valuesEnd = xml.find("</Values>");
        const std::string valuesB64 = xml.substr(valuesStart, valuesEnd - valuesStart);
        std::vector<lso::statscodec::StatEntry> entries;
        try {
            entries = lso::statscodec::parseStatsBase64(valuesB64);
        } catch (...) {
        }
        bool hasEula = false;
        for (const lso::statscodec::StatEntry& entry : entries) {
            if (entry.statId == 252757382u) hasEula = true;
        }
        CHECK(hasEula, __LINE__);
    }

    // --- WriteStats with the parity vector payload (deflated packed stats) ---
    {
        // From plugin/tools/parity-vectors.txt: deflateRaw of a packed stats
        // buffer with a one-byte skip prefix.
        const std::vector<uint8_t> dataField = {
            0x01, 0x63, 0x60, 0x62, 0x60, 0x62, 0x60, 0xf2, 0x0b, 0x96, 0xba, 0xc1, 0xc0, 0xc0, 0xc0,
            0x90, 0x29, 0xbc, 0x43, 0x41, 0xea, 0xdb, 0x84, 0x49, 0xff, 0x21, 0xe0, 0x4b, 0x63, 0xa3,
            0x5c, 0x2d, 0x03, 0x63, 0xdb, 0x02, 0xb5, 0x95, 0x36, 0x01, 0x0c, 0x0c, 0x0c, 0x5a, 0x2b,
            0x7e, 0x7e, 0x8b, 0x77, 0xf0, 0xf8, 0x7a, 0x38, 0x94, 0xeb, 0xdc, 0x96, 0xfd, 0x40, 0x0d, 0x00};
        std::string body = "ticket=T&data=";
        body += std::string(dataField.begin(), dataField.end());
        int status = 0;
        const std::string xml = encryptedPost(
            port, "/gta5/11/gameservices/ProfileStats.asmx/WriteStats", session, body, status);
        CHECK(status == 200, __LINE__);
        CHECK(xml.find("WriteStatsResponse") != std::string::npos, __LINE__);
        CHECK(xml.find("<NumWritten>6</NumWritten>") != std::string::npos, __LINE__);
    }

    // --- ReadStatsByGamer2 echoes the written stats back ---
    {
        // Request the CASH stat written above (2172722813 -> int32 100000) for
        // the actual logged-in gamer.
        const std::string statIds = lso::base64Encode(std::vector<uint8_t>{
            static_cast<uint8_t>((2172722813u >> 24) & 0xFF), static_cast<uint8_t>((2172722813u >> 16) & 0xFF),
            static_cast<uint8_t>((2172722813u >> 8) & 0xFF), static_cast<uint8_t>(2172722813u & 0xFF)});
        CHECK(!session.rockstarId.empty(), __LINE__);
        std::string plaintext = "gamerHandles=NP%202%20" + session.rockstarId +
                                "&statIds=" + statIds;
        int status = 0;
        const std::string xml = encryptedPost(
            port, "/gta5/11/gameservices/ProfileStats.asmx/ReadStatsByGamer2", session, plaintext, status);
        CHECK(status == 200, __LINE__);
        CHECK(xml.find("ReadStatsResponse") != std::string::npos, __LINE__);
        // Reference shape: the base64 payload is the inline text of r, not a
        // nested element.
        const std::string ghOpen = "gh=\"NP 2 " + session.rockstarId + "\">";
        const std::size_t ghPosition = xml.find(ghOpen);
        CHECK(ghPosition != std::string::npos, __LINE__);
        if (ghPosition != std::string::npos) {
            const std::size_t valueStart = ghPosition + ghOpen.size();
            const std::size_t valueEnd = xml.find("</r>", valueStart);
            CHECK(valueEnd != std::string::npos, __LINE__);
            CHECK(xml.find("<stats>", valueStart) == std::string::npos ||
                  xml.find("<stats>", valueStart) > valueEnd, __LINE__);
            if (valueEnd != std::string::npos) {
                const std::string inlineBase64 = xml.substr(valueStart, valueEnd - valueStart);
                std::vector<lso::statscodec::StatEntry> entries;
                try {
                    entries = lso::statscodec::parseStatsOnlyValuesBase64(inlineBase64);
                } catch (...) {
                }
                CHECK(entries.size() == 1, __LINE__);
                CHECK(entries.size() == 1 && entries[0].type == lso::statscodec::kTypeInt32 &&
                          entries[0].intValue == 100000,
                      __LINE__);
            }
        }
    }

    // --- Tunables (encrypted GET) ---
    {
        int status = 0;
        const std::string body = encryptedGet(
            port, "/cloud/11/cloudservices/titles/gta5/ps4/0x1a098062.json", session, status);
        CHECK(status == 200, __LINE__);
        CHECK(body == "ENDPOINT-TEST-TUNABLES", __LINE__);
    }

    // --- Matchmaking: advertise then find (solo session) ---
    {
        int status = 0;
        const std::string advertise = encryptedPost(
            port, "/gta5/11/gameservices/matchmaking.asmx/Advertise", session,
            "ticket=T&numSlots=30&availableSlots=29&attrsJson={\"GAME_MODE\":1,\"Data\":\"BINARYDATA\"}", status);
        CHECK(status == 200, __LINE__);
        CHECK(advertise.find("<MatchId>") != std::string::npos, __LINE__);
        const std::size_t start = advertise.find("<MatchId>") + 9;
        const std::string matchId = advertise.substr(start, advertise.find("</MatchId>") - start);

        const std::string found = encryptedPost(
            port, "/gta5/11/gameservices/matchmaking.asmx/Find", session, "ticket=T", status);
        CHECK(status == 200, __LINE__);
        CHECK(found.find("MatchId=\"" + matchId + "\"") != std::string::npos, __LINE__);
        CHECK(found.find("BINARYDATA") != std::string::npos, __LINE__);

        encryptedPost(port, "/gta5/11/gameservices/matchmaking.asmx/UnadvertiseAll", session, "ticket=T", status);

        // Express matched paths case-insensitively; lock the same behavior in.
        const std::string upperFind = encryptedPost(
            port, "/GTA5/11/GAMESERVICES/MATCHMAKING.ASMX/FIND", session, "ticket=T", status);
        CHECK(status == 200, __LINE__);
        CHECK(upperFind.find("DynamicResponse") != std::string::npos, __LINE__);
    }

    // --- Save upload + download round trip ---
    {
        const std::string saveBody = "SAVE-DATA-\x01\x02-END";
        const std::string multipart =
            "--LSOBOUNDARY\r\n"
            "Content-Disposition: form-data; name=\"file\"; filename=\"mpstats\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n" +
            saveBody + "\r\n--LSOBOUNDARY--\r\n";
        int status = 0;
        // The reference encryptDecryptMiddleware wraps this route, so the
        // multipart body travels RC4-encrypted like every ROS POST.
        const std::vector<uint8_t> encryptedBody = lso::rc4codec::encryptRequestMessage(
            std::vector<uint8_t>(multipart.begin(), multipart.end()), session.sessionKey, "PS4");
        const std::string wireResponse = httpCall(
            port, "POST", "/cloud/11/cloudservices/members/np/1/GTA5/saves/mpstats",
            "multipart/form-data; boundary=LSOBOUNDARY",
            std::string(encryptedBody.begin(), encryptedBody.end()),
            {{"User-Agent", gameUserAgent()},
             {"ros-sessionticket", session.sessionTicket},
             {"x-lso-build", "1.57"}},
            status);
        if (status != 200) {
            std::fprintf(stderr, "[ep] save upload -> %d\n", status);
            std::fflush(stderr);
        }
        CHECK(status == 200, __LINE__);
        const std::vector<uint8_t> decrypted = lso::rc4codec::decryptResponseMessage(
            std::vector<uint8_t>(wireResponse.begin(), wireResponse.end()), session.sessionKey, "PS4");
        const std::string xml = decrypted.size() > 4 ? bytesText(std::vector<uint8_t>(decrypted.begin() + 4, decrypted.end()))
                                                     : std::string();
        CHECK(xml.find("<Status>1<Status>") != std::string::npos, __LINE__);

        const std::string downloadWire = httpCall(
            port, "GET", "/cloud/11/cloudservices/members/np/1/GTA5/saves/mpstats/mpstats", "", "",
            {{"User-Agent", gameUserAgent()},
             {"ros-sessionticket", session.sessionTicket},
             {"x-lso-build", "1.57"}},
            status);
        CHECK(status == 200, __LINE__);
        const std::vector<uint8_t> downloadDecrypted = lso::rc4codec::decryptResponseMessage(
            std::vector<uint8_t>(downloadWire.begin(), downloadWire.end()), session.sessionKey, "PS4");
        std::string downloaded = downloadDecrypted.size() > 4
                                     ? bytesText(std::vector<uint8_t>(downloadDecrypted.begin() + 4, downloadDecrypted.end()))
                                     : std::string();
        // The stored blob is the multipart part body exactly.
        CHECK(downloaded == saveBody, __LINE__);
    }

    // --- Static cloud files (plain) ---
    {
        int status = 0;
        const std::string body = httpCall(port, "GET", "/cloud/11/cloudservices/titles/gta5/ps4/check.json", "", "",
                                          {}, status);
        CHECK(status == 200, __LINE__);
        CHECK(body == "{}", __LINE__);
    }

    // --- Session lifecycle: SignOut revokes the ticket; further calls fail ---
    {
        int status = 0;
        // The reference answers SignOut with an empty 200 body
        // (res.sendStatus(200)).
        encryptedPost(port, "/gta5/11/gameservices/Presence.asmx/SignOut", session, "ticket=T", status);
        CHECK(status == 200, __LINE__);

        // The revoked ticket must now be rejected with 401 by the middleware.
        const std::string after = encryptedPost(
            port, "/gta5/11/gameservices/Presence.asmx/Query", session, "ticket=T", status);
        CHECK(status == 401, __LINE__);
        (void)after;

        // A fresh login round-trip must succeed (re-login after sign-out).
        GameSession fresh;
        CHECK(loginSession(port, fresh), __LINE__);
        CHECK(!fresh.sessionTicket.empty(), __LINE__);
        CHECK(fresh.sessionTicket != session.sessionTicket, __LINE__);
    }

    server.stop();

    if (failures == 0) {
        std::fprintf(stderr, "endpoint_test: all checks passed\n");
        return 0;
    }
    return 1;
}
