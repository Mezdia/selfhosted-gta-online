#include "lso/httpserver.hpp"

#if defined(__ORBIS__)
#include "lso/ps4.hpp"
#endif

#if defined(__ORBIS__)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#elif defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <cctype>
#include <cstring>
#include <stdexcept>
#include <string>

#if !defined(__ORBIS__)
#include <thread>
#endif

#if defined(_WIN32) && !defined(__ORBIS__)
// Windows sockets shim: the code keeps POSIX-style int fds and calls.
namespace lso::http::winsock {

struct WsaInit {
    WsaInit() {
        WSADATA data;
        WSAStartup(MAKEWORD(2, 2), &data);
    }
    ~WsaInit() { WSACleanup(); }
};

inline WsaInit& wsa() {
    static WsaInit instance;
    return instance;
}

inline int close(int fd) { return ::closesocket(static_cast<SOCKET>(fd)); }
inline int shutdown(int fd, int how) { return ::shutdown(static_cast<SOCKET>(fd), how); }
inline int accept(int fd, sockaddr* addr, socklen_t* len) {
    return static_cast<int>(::accept(static_cast<SOCKET>(fd), addr, len));
}
inline int setsockopt(int fd, int level, int option, const char* value, socklen_t length) {
    return ::setsockopt(static_cast<SOCKET>(fd), level, option, value, static_cast<int>(length));
}
inline int recv(int fd, char* buffer, int size, int flags) {
    return ::recv(static_cast<SOCKET>(fd), buffer, size, flags);
}
inline int send(int fd, const char* buffer, int size, int flags) {
    return ::send(static_cast<SOCKET>(fd), buffer, size, flags);
}

} // namespace lso::http::winsock
#define LSO_SOCK(call) (lso::http::winsock::call)
#else
#define LSO_SOCK(call) (::call)
#endif

namespace lso::http {

namespace {

constexpr std::size_t kMaxHeaderBytes = 64 * 1024;
constexpr std::size_t kMaxBodyBytes = 32 * 1024 * 1024; // photo uploads (25 MB) plus slack

#if defined(__ORBIS__)
// Minimal dotted-quad parser standing in for inet_pton (not exported by
// libkernel); returns 1 on success like the POSIX function.
bool lsoParseIpv4(const char* text, void* out) {
    auto* bytes = static_cast<uint8_t*>(out);
    int index = 0;
    long value = -1;
    int digits = 0;
    for (const char* p = text;; ++p) {
        if (*p >= '0' && *p <= '9') {
            value = (value < 0 ? 0 : value) * 10 + (*p - '0');
            if (++digits > 3 || value > 255) return false;
            continue;
        }
        if (digits == 0) return false; // empty octet
        bytes[index++] = static_cast<uint8_t>(value);
        value = -1;
        digits = 0;
        if (*p == '\0') return index == 4;
        if (*p != '.' || index == 4) return false;
    }
}
#endif

std::string toLower(const std::string& value) {
    std::string result = value;
    for (char& character : result) {
        character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
    }
    return result;
}

bool sendAll(int fd, const uint8_t* data, std::size_t size) {
    std::size_t sent = 0;
    while (sent < size) {
        const ssize_t written = static_cast<ssize_t>(
            LSO_SOCK(send(fd, reinterpret_cast<const char*>(data + sent),
                          static_cast<int>(size - sent), 0)));
        if (written <= 0) return false;
        sent += static_cast<std::size_t>(written);
    }
    return true;
}

// Reads until the end of the header block, applying the same limit the
// reference Express stack does.
bool readRequest(int fd, Request& request) {
    std::string raw;
    char buffer[4096];
    std::size_t headerEnd = std::string::npos;

    while (raw.size() < kMaxHeaderBytes) {
        // Try to locate the header terminator in what we have.
        headerEnd = raw.find("\r\n\r\n");
        if (headerEnd != std::string::npos) break;
        const ssize_t received = static_cast<ssize_t>(LSO_SOCK(recv(fd, buffer, sizeof(buffer), 0)));
        if (received <= 0) return false;
        raw.append(buffer, static_cast<std::size_t>(received));
#if defined(__ORBIS__)
        // A TLS ClientHello hitting the plain-HTTP loopback means some URL still
        // used https:// (not rewritten). Log the printable host runs (SNI) so
        // the unrewritten download target is visible in the boot log.
        if (raw.size() >= 2 && static_cast<uint8_t>(raw[0]) == 0x16 &&
            static_cast<uint8_t>(raw[1]) == 0x03) {
            std::string runs;
            std::string current;
            for (std::size_t i = 0; i < raw.size() && i < 1024; ++i) {
                const char c = raw[i];
                const bool hostChar = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                                      (c >= '0' && c <= '9') || c == '.' || c == '-';
                if (hostChar) {
                    current.push_back(c);
                } else {
                    if (current.size() >= 6 && current.find('.') != std::string::npos) {
                        if (!runs.empty()) runs += ',';
                        runs += current;
                    }
                    current.clear();
                }
            }
            lso::ps4::log("tls-hello on plain server; host runs: [" + runs + "]");
            return false;
        }
#endif
    }
    if (headerEnd == std::string::npos) return false;

    // Parse the request line.
    const std::size_t lineEnd = raw.find("\r\n");
    if (lineEnd == std::string::npos) return false;
    const std::string requestLine = raw.substr(0, lineEnd);
    {
        std::size_t firstSpace = requestLine.find(' ');
        std::size_t secondSpace = requestLine.find(' ', firstSpace + 1);
        if (firstSpace == std::string::npos || secondSpace == std::string::npos) return false;
        request.method = requestLine.substr(0, firstSpace);
        std::string target = requestLine.substr(firstSpace + 1, secondSpace - firstSpace - 1);
        request.httpVersion = requestLine.substr(secondSpace + 1);
        const std::size_t question = target.find('?');
        if (question != std::string::npos) {
            request.path = target.substr(0, question);
            request.query = target.substr(question + 1);
        } else {
            request.path = target;
        }
    }

    // Parse headers.
    std::size_t position = lineEnd + 2;
    while (position < headerEnd) {
        const std::size_t end = raw.find("\r\n", position);
        const std::string line = raw.substr(position, end == std::string::npos ? std::string::npos : end - position);
        position = end == std::string::npos ? raw.size() : end + 2;
        const std::size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string name = toLower(line.substr(0, colon));
        std::string value = line.substr(colon + 1);
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.erase(value.begin());
        request.headers[name] = value;
    }

    // Read the body.
    std::size_t bodyStart = headerEnd + 4;
    std::size_t contentLength = 0;
    bool chunked = false;
    auto headerIt = request.headers.find("content-length");
    if (headerIt != request.headers.end()) {
        contentLength = static_cast<std::size_t>(std::strtoull(headerIt->second.c_str(), nullptr, 10));
    }
    headerIt = request.headers.find("transfer-encoding");
    if (headerIt != request.headers.end() && headerIt->second.find("chunked") != std::string::npos) {
        chunked = true;
    }

    // Expect: 100-continue — Node's http server auto-answers it; without this
    // some clients (notably large multipart uploads) stall waiting for it.
    headerIt = request.headers.find("expect");
    if (headerIt != request.headers.end() &&
        toLower(headerIt->second).find("100-continue") != std::string::npos) {
        const char* interim = "HTTP/1.1 100 Continue\r\n\r\n";
        sendAll(fd, reinterpret_cast<const uint8_t*>(interim), std::strlen(interim));
    }

    if (chunked) {
        std::string remaining = raw.substr(bodyStart);
        while (true) {
            std::size_t lineBreak = remaining.find("\r\n");
            while (lineBreak == std::string::npos) {
                const ssize_t received = static_cast<ssize_t>(LSO_SOCK(recv(fd, buffer, sizeof(buffer), 0)));
                if (received <= 0) return false;
                remaining.append(buffer, static_cast<std::size_t>(received));
                lineBreak = remaining.find("\r\n");
            }
            const std::string sizeLine = remaining.substr(0, lineBreak);
            const std::size_t semicolon = sizeLine.find(';');
            const std::string sizeText =
                semicolon == std::string::npos ? sizeLine : sizeLine.substr(0, semicolon);
            const std::size_t chunkSize = static_cast<std::size_t>(std::strtoull(sizeText.c_str(), nullptr, 16));
            remaining.erase(0, lineBreak + 2);
            if (chunkSize == 0) break;
            // Reject oversized chunks before any size arithmetic: a chunk size
            // near SIZE_MAX would wrap both the cap sum and chunkSize + 2 and
            // turn remaining.begin() + chunkSize into a wild iterator.
            if (chunkSize > kMaxBodyBytes) return false;
            if (request.body.size() + chunkSize > kMaxBodyBytes) return false;

            while (remaining.size() < chunkSize + 2) {
                const ssize_t received = static_cast<ssize_t>(LSO_SOCK(recv(fd, buffer, sizeof(buffer), 0)));
                if (received <= 0) return false;
                remaining.append(buffer, static_cast<std::size_t>(received));
            }
            request.body.insert(request.body.end(), remaining.begin(), remaining.begin() + chunkSize);
            remaining.erase(0, chunkSize + 2);
        }
    } else if (contentLength > 0) {
        if (contentLength > kMaxBodyBytes) return false;
        if (raw.size() > bodyStart) {
            const std::size_t available = raw.size() - bodyStart;
            const std::size_t take = available < contentLength ? available : contentLength;
            request.body.insert(request.body.end(), raw.begin() + bodyStart, raw.begin() + bodyStart + take);
        }
        while (request.body.size() < contentLength) {
            const ssize_t received = static_cast<ssize_t>(LSO_SOCK(recv(fd, buffer, sizeof(buffer), 0)));
            if (received <= 0) return false;
            request.body.insert(request.body.end(), buffer, buffer + received);
        }
        if (request.body.size() > contentLength) {
            request.body.resize(contentLength);
        }
    }

    return true;
}

void writeResponse(int fd, const Response& response) {
    std::string head = "HTTP/1.1 " + std::to_string(response.status);
    switch (response.status) {
        case 200: head += " OK"; break;
        case 400: head += " Bad Request"; break;
        case 401: head += " Unauthorized"; break;
        case 403: head += " Forbidden"; break;
        case 404: head += " Not Found"; break;
        case 405: head += " Method Not Allowed"; break;
        case 500: head += " Internal Server Error"; break;
        case 501: head += " Not Implemented"; break;
        case 503: head += " Service Unavailable"; break;
        default: head += " Status"; break;
    }
    head += "\r\n";

    bool hasType = false;
    for (const auto& header : response.headers) {
        const std::string lowerName = toLower(header.first);
        if (lowerName == "content-type") hasType = true;
        // Content-Length is computed below; a handler-set value would produce
        // a duplicate (and request-smuggling-shaped) header.
        if (lowerName == "content-length") continue;
        head += header.first + ": " + header.second + "\r\n";
    }
    if (!hasType && !response.body.empty()) {
        head += "Content-Type: application/octet-stream\r\n";
    }
    head += "Content-Length: " + std::to_string(response.body.size()) + "\r\n";
    head += "Cache-Control: public, max-age=0, immutable\r\n";
    head += "Connection: close\r\n\r\n";

    const std::string headBytes = head;
    if (!sendAll(fd, reinterpret_cast<const uint8_t*>(headBytes.data()), headBytes.size())) return;
    if (!response.body.empty()) {
        sendAll(fd, response.body.data(), response.body.size());
    }
}

} // namespace

Server::Server() = default;

Server::~Server() {
    stop();
}

int Server::start(const std::string& bindAddress, int port, Handler handler) {
    handler_ = std::move(handler);

#if defined(_WIN32) && !defined(__ORBIS__)
    winsock::wsa(); // ensure WSAStartup before any socket call
#endif

    listenFd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listenFd_ < 0) return -1;

    int reuse = 1;
#if defined(_WIN32) && !defined(__ORBIS__)
    ::setsockopt(static_cast<SOCKET>(listenFd_), SOL_SOCKET, SO_REUSEADDR,
                 reinterpret_cast<const char*>(&reuse), sizeof(reuse));
#else
    ::setsockopt(listenFd_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#endif

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<uint16_t>(port));
    if (bindAddress.empty() || bindAddress == "0.0.0.0") {
        address.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (bindAddress == "127.0.0.1" || bindAddress == "localhost") {
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else {
#if defined(__ORBIS__)
        // libkernel exports no inet_pton; the plugin only ever binds dotted
        // quads from lso.ini, so a minimal parser covers it.
        if (!lsoParseIpv4(bindAddress.c_str(), &address.sin_addr)) {
#else
        if (::inet_pton(AF_INET, bindAddress.c_str(), &address.sin_addr) != 1) {
#endif
            LSO_SOCK(close(listenFd_));
            listenFd_ = -1;
            return -1;
        }
    }

    if (::bind(listenFd_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        LSO_SOCK(close(listenFd_));
        listenFd_ = -1;
        return -1;
    }
    if (::listen(listenFd_, 16) != 0) {
        LSO_SOCK(close(listenFd_));
        listenFd_ = -1;
        return -1;
    }

    sockaddr_in bound{};
    socklen_t boundLength = sizeof(bound);
    if (::getsockname(listenFd_, reinterpret_cast<sockaddr*>(&bound), &boundLength) == 0) {
        port_ = ntohs(bound.sin_port);
    }

    running_ = true;
#if defined(__ORBIS__)
    pthread_attr_init(&threadAttr_);
    pthread_attr_setdetachstate(&threadAttr_, PTHREAD_CREATE_JOINABLE);
    if (pthread_create(&acceptThread_, &threadAttr_, [](void* self) -> void* {
            static_cast<Server*>(self)->acceptLoop();
            return nullptr;
        }, this) != 0) {
        running_ = false;
        LSO_SOCK(close(listenFd_));
        listenFd_ = -1;
        return -1;
    }
#else
    acceptThread_ = std::thread([this]() { acceptLoop(); });
#endif
    return port_;
}

#if defined(__ORBIS__)
namespace {
struct ConnectionArg {
    Server* server;
    int fd;
    std::string clientIp;
};
} // namespace

void* Server::connectionMain(void* argument) {
    auto* arg = static_cast<ConnectionArg*>(argument);
    arg->server->handleConnection(arg->fd, arg->clientIp);
    delete arg;
    return nullptr;
}
#endif

void Server::acceptLoop() {
    while (running_) {
        sockaddr_in peer{};
        socklen_t peerLength = sizeof(peer);
        const int fd = LSO_SOCK(accept(listenFd_, reinterpret_cast<sockaddr*>(&peer), &peerLength));
        if (fd < 0) {
            if (!running_) break;
            continue;
        }

        // Receive/send timeouts: without them a client that stalls mid-request
        // would block the connection handler forever — and on ORBIS, where the
        // connection is served inline on the accept thread, all networking.
#if defined(_WIN32) && !defined(__ORBIS__)
        const DWORD socketTimeoutMs = 30000; // Windows: milliseconds
        LSO_SOCK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO,
                            reinterpret_cast<const char*>(&socketTimeoutMs), sizeof(socketTimeoutMs)));
        LSO_SOCK(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO,
                            reinterpret_cast<const char*>(&socketTimeoutMs), sizeof(socketTimeoutMs)));
#else
        const timeval socketTimeout{30, 0}; // POSIX/ORBIS: seconds + microseconds
        LSO_SOCK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &socketTimeout, sizeof(socketTimeout)));
        LSO_SOCK(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &socketTimeout, sizeof(socketTimeout)));
#endif

        char ipBuffer[INET_ADDRSTRLEN] = {0};
        if (::inet_ntop(AF_INET, &peer.sin_addr, ipBuffer, sizeof(ipBuffer)) == nullptr) {
            std::strncpy(ipBuffer, "127.0.0.1", sizeof(ipBuffer) - 1);
        }
        const std::string clientIp = ipBuffer;
#if defined(__ORBIS__)
        // One detached worker thread per connection (mirrors the host
        // build): the game issues parallel ROS calls, and inline serving
        // let a single stalled client block every other connection for
        // up to the 30 s socket timeouts. Handlers are stateless and
        // SQLite runs with SQLITE_THREADSAFE=1, so concurrent dispatch
        // is safe.
        auto* arg = new ConnectionArg{this, fd, clientIp};
        pthread_attr_t attributes;
        pthread_attr_init(&attributes);
        pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&attributes, 512 * 1024);
        pthread_t worker{};
        if (pthread_create(&worker, &attributes, &Server::connectionMain, arg) != 0) {
            delete arg;
            LSO_SOCK(close(fd));
        }
        pthread_attr_destroy(&attributes);
#else
        std::thread([this, fd, clientIp]() { handleConnection(fd, clientIp); }).detach();
#endif
    }
}

void Server::handleConnection(int fd, const std::string& clientIp) {
    Request request;
    request.clientIp = clientIp;
#if defined(__ORBIS__)
    // Backstop hook arming: the boot poller normally arms the hooks long
    // before the first connection; this call is a cheap no-op once armed
    // (guarded atomically inside armHooks) but guarantees the inventory
    // still happens if the poller thread could not spawn.
    lso::ps4::logModuleInventory();
#endif
    if (readRequest(fd, request)) {
        Response response;
        if (handler_) {
            try {
                handler_(request, response);
            } catch (...) {
                response = Response{};
                response.status = 500;
                response.body = std::vector<uint8_t>({'I', 'n', 't', 'e', 'r', 'n', 'a', 'l', ' ',
                                                      'S', 'e', 'r', 'v', 'e', 'r', ' ', 'E', 'r', 'r', 'o', 'r'});
            }
        } else {
            response.status = 404;
        }
#if defined(__ORBIS__)
        // Visibility into whether the patched game actually reaches the
        // loopback server: method, requested Host, path and status.
        const auto hostIt = request.headers.find("host");
        const std::string hostHeader =
            hostIt != request.headers.end() ? hostIt->second : std::string("(no-host)");
        lso::ps4::log("http " + request.method + " " + hostHeader + " " + request.path + " -> " +
                      std::to_string(response.status));
#endif
        writeResponse(fd, response);
    }
    LSO_SOCK(close(fd));
}

void Server::stop() {
    if (!running_ && listenFd_ < 0) return;
    running_ = false;
    if (listenFd_ >= 0) {
#if defined(_WIN32) && !defined(__ORBIS__)
        LSO_SOCK(shutdown(listenFd_, SD_BOTH));
#else
        LSO_SOCK(shutdown(listenFd_, SHUT_RDWR));
#endif
        LSO_SOCK(close(listenFd_));
        listenFd_ = -1;
    }
#if !defined(__ORBIS__)
    if (acceptThread_.joinable()) {
        acceptThread_.join();
    }
#else
    if (acceptThread_) {
        pthread_join(acceptThread_, nullptr);
        acceptThread_ = 0;
    }
#endif
}

} // namespace lso::http
