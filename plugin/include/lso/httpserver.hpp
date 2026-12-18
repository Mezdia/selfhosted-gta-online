#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

#if defined(__ORBIS__)
#include <pthread.h>
#else
#include <thread>
#endif

namespace lso::http {

// A parsed HTTP/1.1 request. Only the pieces the ROS handlers need are kept.
struct Request {
    std::string method;
    std::string path;        // path only, no query
    std::string query;       // raw query string (after '?')
    std::string httpVersion;
    std::map<std::string, std::string> headers; // lowercased names
    std::vector<uint8_t> body;
    std::string clientIp;    // dotted peer address
};

struct Response {
    int status = 200;
    std::map<std::string, std::string> headers; // exact-cased names as sent
    std::vector<uint8_t> body;
    // Encrypted-route middleware RC4-wraps responses unless this is set.
    bool noEncrypt = false;
};

using Handler = std::function<void(const Request&, Response&)>;

// Blocking minimal HTTP/1.1 server over POSIX sockets. One listener thread;
// every accepted connection is dispatched onto a detached worker thread
// (host: std::thread, ORBIS: pthread) — the game issues parallel ROS calls
// and inline serving let one stalled client block all the others.
class Server {
public:
    Server();
    ~Server();

    // Binds and starts accepting. port 0 binds an ephemeral port. Returns the
    // actually bound port, or -1 on failure.
    int start(const std::string& bindAddress, int port, Handler handler);
    void stop();

    int port() const { return port_; }
    bool running() const { return running_; }

private:
    void acceptLoop();
    void handleConnection(int fd, const std::string& clientIp);
#if defined(__ORBIS__)
    static void* connectionMain(void* argument);
#endif

    std::atomic<bool> running_{false};
    int listenFd_ = -1;
    int port_ = 0;
    Handler handler_;
#if defined(__ORBIS__)
    pthread_t acceptThread_{};
    pthread_attr_t threadAttr_{};
#else
    std::thread acceptThread_;
#endif
};

} // namespace lso::http
