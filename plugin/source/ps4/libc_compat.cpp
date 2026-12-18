// Musl-named libc compatibility shims for the SceLibcInternal link.
//
// libc++.a / libc++abi.a are built against the OpenOrbis musl headers and
// reference musl's libc names (__errno_location, __assert_fail, syscall),
// which the game's own libc does not export. This TU provides the small
// surface they need; getaddrinfo/freeaddrinfo propagated from
// SceLibcInternal's own imports are handled with --allow-shlib-undefined
// (the plugin never resolves DNS).

#include "lso/ps4.hpp"

#if defined(__ORBIS__)

#include <cstdlib>
#include <cstring>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>

namespace {

// Dotted-quad parser mirroring httpserver's lsoParseIpv4 (libkernel exports
// no inet_pton and the resolver functions are not usable here).
bool compatParseIpv4(const char* text, uint8_t* bytes) {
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

} // namespace

extern "C" {

int* __errno_location(void) {
    // Thread-local errno slot; the initializer is constant so no guard
    // machinery is involved.
    static thread_local int lso_errno;
    return &lso_errno;
}

void __assert_fail(const char* expression, const char* file, unsigned int line, const char* function) {
    lso::ps4::log(std::string("assert failed: ") + (expression ? expression : "?") +
                  " at " + (file ? file : "?") + ":" + std::to_string(line) +
                  " (" + (function ? function : "?") + ")");
    abort();
}

long syscall(long number, ...) {
    // Only reachable through libc++abi's futex-based magic-static guards
    // under contention; the boot path is single-threaded and uncontended.
    (void)number;
    return -1;
}

// Numeric-only getaddrinfo: the plugin talks to the loopback literal
// (127.0.0.1) that the embedded server binds, so name resolution is out of
// scope by design.
int getaddrinfo(const char* node, const char* service, const struct addrinfo* hints, struct addrinfo** result) {
    if (result) *result = nullptr;
    if (!node || !service || !result) return EAI_NONAME;

    uint8_t bytes[4] = {0, 0, 0, 0};
    if (!compatParseIpv4(node, bytes)) return EAI_NONAME;

    long port = 0;
    int digits = 0;
    for (const char* p = service; *p; ++p) {
        if (*p < '0' || *p > '9') return EAI_SERVICE;
        port = port * 10 + (*p - '0');
        if (++digits > 5 || port > 65535) return EAI_SERVICE;
    }
    if (port <= 0) return EAI_SERVICE;

    auto* entry = static_cast<struct addrinfo*>(malloc(sizeof(struct addrinfo)));
    auto* address = static_cast<struct sockaddr_in*>(malloc(sizeof(struct sockaddr_in)));
    if (!entry || !address) {
        free(entry);
        free(address);
        return EAI_MEMORY;
    }

    memset(entry, 0, sizeof(*entry));
    memset(address, 0, sizeof(*address));
    address->sin_len = sizeof(struct sockaddr_in);
    address->sin_family = AF_INET;
    address->sin_port = static_cast<uint16_t>((static_cast<unsigned>(port) >> 8) & 0xFF) |
                        static_cast<uint16_t>((static_cast<unsigned>(port) & 0xFF) << 8);
    memcpy(&address->sin_addr, bytes, 4);

    if (hints) {
        entry->ai_flags = hints->ai_flags;
        entry->ai_family = AF_INET;
        entry->ai_socktype = hints->ai_socktype ? hints->ai_socktype : SOCK_STREAM;
        entry->ai_protocol = hints->ai_protocol;
    } else {
        entry->ai_family = AF_INET;
        entry->ai_socktype = SOCK_STREAM;
    }
    entry->ai_addrlen = sizeof(struct sockaddr_in);
    entry->ai_addr = reinterpret_cast<struct sockaddr*>(address);
    entry->ai_next = nullptr;
    *result = entry;
    return 0;
}

void freeaddrinfo(struct addrinfo* result) {
    while (result) {
        struct addrinfo* next = result->ai_next;
        free(result->ai_addr);
        free(result);
        result = next;
    }
}

} // extern "C"

#endif // __ORBIS__
