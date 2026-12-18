// Inline detour engine + HTTP interception hooks (P1).
//
// The official LosSantosOnlinePlugin hooks libSceHttp with trampolines and
// injects an identity header; this is the local equivalent foundation. The
// detour is installed only when the target's prologue matches an exact, known
// instruction form; anything unrecognised is refused (fail-closed) and the raw
// bytes are logged, so the engine can never silently corrupt a function.

#include "lso/ps4.hpp"
#include "lso/patch.hpp"

#if defined(__ORBIS__)

#include <orbis/libkernel.h>

#include <cstdint>
#include <cstring>
#include <string>

namespace lso::ps4 {

namespace {

// One executable trampoline page shared by the installed hooks. The trampoline
// replays the stolen prologue bytes then jumps back into the original body.
alignas(4096) uint8_t g_trampolinePage[4096] = {};
std::size_t g_trampolineCursor = 0;

// Signatures follow the OpenOrbis SDK headers exactly (orbis/Http.h):
//   sceHttpCreateConnectionWithURL(int templateId, const char* url, bool isKeepalive)
//   sceHttpCreateRequestWithURL(int connId, int method, const char* url,
//                               unsigned long long contentLength)
// The keepalive parameter was previously missing from the connection hook —
// the trampoline then received whatever the hook left in the third argument
// register.
using CreateRequestWithUrlFn = int (*)(int connId, int method, const char* url, unsigned long long contentLength);
using CreateConnectionWithUrlFn = int (*)(int templateId, const char* url, bool isKeepalive);

CreateRequestWithUrlFn g_trampolineCreateRequest = nullptr;
CreateConnectionWithUrlFn g_trampolineCreateConnection = nullptr;

// Exact-form prologue instruction length, or 0 when the encoding is not one we
// have proven. Only canonical prologue forms are accepted.
std::size_t prologueInsnLength(const uint8_t* p) {
    if (p[0] == 0xF3 && p[1] == 0x0F && p[2] == 0x1E && p[3] == 0xFA) return 4; // endbr64
    if (p[0] >= 0x50 && p[0] <= 0x57) return 1;                                  // push r64
    if (p[0] == 0x41 && p[1] >= 0x50 && p[1] <= 0x57) return 2;                  // push r8-r15
    if (p[0] == 0x48 && p[1] == 0x89 && p[2] == 0xE5) return 3;                  // mov rbp,rsp
    if (p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xEC) return 4;                  // sub rsp,imm8
    if (p[0] == 0x48 && p[1] == 0x81 && p[2] == 0xEC) return 7;                  // sub rsp,imm32
    if (p[0] == 0x48 && p[1] == 0x89 && (p[2] == 0x5C || p[2] == 0x6C) && p[3] == 0x24) return 5; // mov [rsp+i],rbx/rbp
    if (p[0] == 0x48 && p[1] == 0x89 && (p[2] == 0x74 || p[2] == 0x7C) && p[3] == 0x24) return 5; // mov [rsp+i],rsi/rdi
    if (p[0] == 0x4C && p[1] == 0x89 && p[2] >= 0x64 && p[2] <= 0x7C && p[3] == 0x24) return 5;   // mov [rsp+i],r8-r15
    if (p[0] == 0x48 && p[1] == 0x8B && p[2] == 0xC4) return 3;                  // mov rax,rsp
    if (p[0] == 0x48 && p[1] == 0x8B && (p[2] == 0x5C || p[2] == 0x6C || p[2] == 0x74 || p[2] == 0x7C) && p[3] == 0x24) return 5; // mov r64,[rsp+i]
    return 0;
}

std::string hexBytes(const uint8_t* p, std::size_t n) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (std::size_t i = 0; i < n; ++i) {
        out.push_back(digits[p[i] >> 4]);
        out.push_back(digits[p[i] & 0x0F]);
    }
    return out;
}

// Installs an absolute jmp detour. Returns the trampoline (callable copy of the
// original) or nullptr when the prologue is not a proven-safe form.
void* installDetour(void* target, void* hook, const char* name) {
    auto* code = static_cast<uint8_t*>(target);
    // Follow import thunks (jmp rel32 / jmp qword [rip+disp]) to the real body;
    // lib* exports are frequently 5-byte jump stubs padded with NOPs.
    for (int hop = 0; hop < 4; ++hop) {
        if (code[0] == 0xE9) {
            std::int32_t rel = 0;
            std::memcpy(&rel, code + 1, 4);
            code = code + 5 + rel;
        } else if (code[0] == 0xFF && code[1] == 0x25) {
            std::int32_t disp = 0;
            std::memcpy(&disp, code + 2, 4);
            void* next = nullptr;
            std::memcpy(&next, code + 6 + disp, 8);
            if (!next) break;
            code = static_cast<uint8_t*>(next);
        } else {
            break;
        }
    }

    std::size_t stolen = 0;
    while (stolen < 24) {
        const std::size_t length = prologueInsnLength(code + stolen);
        if (length == 0) {
            log(std::string("hook refused (unknown prologue) ") + name + " bytes=" + hexBytes(code, 24));
            return nullptr;
        }
        stolen += length;
        if (stolen >= 14) break;
    }
    if (stolen < 14 || stolen + 14 > 64 || g_trampolineCursor + 64 > sizeof(g_trampolinePage)) {
        log(std::string("hook refused (no space / short prologue) ") + name);
        return nullptr;
    }

    // Build the trampoline: stolen bytes + absolute jmp back to target+stolen.
    uint8_t* trampoline = g_trampolinePage + g_trampolineCursor;
    std::memcpy(trampoline, code, stolen);
    trampoline[stolen + 0] = 0xFF;
    trampoline[stolen + 1] = 0x25;
    trampoline[stolen + 2] = 0x00;
    trampoline[stolen + 3] = 0x00;
    trampoline[stolen + 4] = 0x00;
    trampoline[stolen + 5] = 0x00;
    const std::uint64_t backAddress = reinterpret_cast<std::uint64_t>(code + stolen);
    std::memcpy(trampoline + stolen + 6, &backAddress, 8);

    // Make the trampoline page executable, and the target's page writable+
    // executable. mprotect requires page-aligned addresses.
    if (sceKernelMprotect(g_trampolinePage, sizeof(g_trampolinePage), 0x7) != 0) {
        log(std::string("hook refused (trampoline mprotect) ") + name);
        return nullptr;
    }
    const std::uintptr_t pageStart = reinterpret_cast<std::uintptr_t>(code) & ~static_cast<std::uintptr_t>(0xFFF);
    if (sceKernelMprotect(reinterpret_cast<void*>(pageStart), 0x2000, 0x7) != 0) {
        log(std::string("hook refused (target mprotect) ") + name);
        return nullptr;
    }

    // Overwrite the prologue with: jmp qword ptr [rip+0] ; .quad hook
    uint8_t patch[14];
    patch[0] = 0xFF; patch[1] = 0x25;
    patch[2] = 0x00; patch[3] = 0x00; patch[4] = 0x00; patch[5] = 0x00;
    const std::uint64_t hookAddress = reinterpret_cast<std::uint64_t>(hook);
    std::memcpy(patch + 6, &hookAddress, 8);
    std::memcpy(code, patch, sizeof(patch));
    for (std::size_t i = 14; i < stolen; ++i) code[i] = 0x90; // pad the un-replayed tail

    g_trampolineCursor += ((stolen + 14 + 15) / 16 + 1) * 16;

    if (std::memcmp(code, patch, sizeof(patch)) != 0) {
        log(std::string("hook verify FAILED ") + name);
        return nullptr;
    }
    log(std::string("hook installed ") + name + " stolen=" + std::to_string(stolen));
    return trampoline;
}

void logUrl(const char* function, const char* url) {
    if (!url || reinterpret_cast<std::uintptr_t>(url) < 0x10000) {
        log(std::string("hooked ") + function + " url=(null)");
        return;
    }
    std::string text;
    for (int i = 0; i < 250 && url[i] != '\0'; ++i) {
        const char c = url[i];
        text.push_back((c >= 0x20 && c <= 0x7E) ? c : '.');
    }
    log(std::string("hooked ") + function + " url=" + text);
}

} // namespace

extern "C" int lsoHookCreateRequestWithUrl(int connId, int method, const char* url, unsigned long long contentLength) {
    logUrl("sceHttpCreateRequestWithURL", url);
    if (!g_trampolineCreateRequest) return -1;
    // A URL built at runtime never existed as a patchable literal: rewrite
    // the copy handed to libSceHttp (rockstar host -> loopback, https ->
    // http). The buffer only needs to live for this synchronous call —
    // libSceHttp parses the URL inside the trampoline.
    if (url && reinterpret_cast<std::uintptr_t>(url) >= 0x10000) {
        std::string rewritten;
        if (rewriteRosUrl(url, localServerPort(), rewritten)) {
            log("url rewrite -> " + rewritten.substr(0, 160));
            return g_trampolineCreateRequest(connId, method, rewritten.c_str(), contentLength);
        }
    }
    return g_trampolineCreateRequest(connId, method, url, contentLength);
}

extern "C" int lsoHookCreateConnectionWithUrl(int templateId, const char* url, bool isKeepalive) {
    logUrl("sceHttpCreateConnectionWithURL", url);
    if (!g_trampolineCreateConnection) return -1;
    if (url && reinterpret_cast<std::uintptr_t>(url) >= 0x10000) {
        std::string rewritten;
        if (rewriteRosUrl(url, localServerPort(), rewritten)) {
            log("url rewrite -> " + rewritten.substr(0, 160));
            return g_trampolineCreateConnection(templateId, rewritten.c_str(), isKeepalive);
        }
    }
    return g_trampolineCreateConnection(templateId, url, isKeepalive);
}

// Each hook installs at most once: the boot poller retries arming while the
// game's networking modules are still loading, and re-detouring an already
// hooked prologue would follow our own jmp into the hook body.
bool g_installedCreateRequestWithUrl = false;
bool g_installedCreateConnectionWithUrl = false;

void installHttpHooks(void* createRequestWithUrl, void* createConnectionWithUrl) {
    if (createRequestWithUrl && !g_installedCreateRequestWithUrl) {
        void* trampoline = installDetour(createRequestWithUrl,
                                         reinterpret_cast<void*>(&lsoHookCreateRequestWithUrl),
                                         "sceHttpCreateRequestWithURL");
        if (trampoline) {
            g_trampolineCreateRequest = reinterpret_cast<CreateRequestWithUrlFn>(trampoline);
            g_installedCreateRequestWithUrl = true;
        }
    }
    if (createConnectionWithUrl && !g_installedCreateConnectionWithUrl) {
        void* trampoline = installDetour(createConnectionWithUrl,
                                         reinterpret_cast<void*>(&lsoHookCreateConnectionWithUrl),
                                         "sceHttpCreateConnectionWithURL");
        if (trampoline) {
            g_trampolineCreateConnection = reinterpret_cast<CreateConnectionWithUrlFn>(trampoline);
            g_installedCreateConnectionWithUrl = true;
        }
    }
}

// ---- Network resolver / host-path HTTP hooks (the game's own stack) ----

namespace {

using ResolverNtoaFn = int (*)(int rid, const char* hostname, void* addr, int timeout, int retry, int flags);
// sceHttpCreateConnection(int tmplId, const char* serverName, const char* scheme,
//                         uint16_t port, int isEnableKeepalive) — per orbis/Http.h
// the scheme is the STRING "http"/"https", not an enum. The previous
// declaration read it as `unsigned short`, which truncated the pointer and
// forwarded garbage to the real function whenever this hook fired.
using CreateConnectionFn = int (*)(int templateId, const char* serverName, const char* scheme,
                                   uint16_t port, int isEnableKeepalive);
using CreateRequestFn = int (*)(int connId, int method, const char* path, unsigned long long contentLength);

ResolverNtoaFn g_trampolineResolver = nullptr;
CreateConnectionFn g_trampolineCreateConnectionHost = nullptr;
CreateRequestFn g_trampolineCreateRequestPath = nullptr;

char lowerAscii(char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }

bool endsWithRockstar(const char* hostname) {
    static const char kSuffix[] = "rockstargames.com";
    const int suffixLen = static_cast<int>(sizeof(kSuffix) - 1);
    int length = 0;
    while (hostname[length] != '\0') ++length;
    if (length < suffixLen) return false;
    for (int i = 0; i < suffixLen; ++i) {
        if (lowerAscii(hostname[length - suffixLen + i]) != kSuffix[i]) return false;
    }
    return true;
}

void logHost(const char* label, const char* value) {
    if (!value || reinterpret_cast<std::uintptr_t>(value) < 0x10000) {
        log(std::string(label) + "=(null)");
        return;
    }
    std::string text;
    for (int i = 0; i < 200 && value[i] != '\0'; ++i) {
        const char c = value[i];
        text.push_back((c >= 0x20 && c <= 0x7E) ? c : '.');
    }
    log(std::string(label) + "=" + text);
}

} // namespace

extern "C" int lsoHookResolverNtoa(int rid, const char* hostname, void* addr, int timeout, int retry, int flags) {
    // Redirect every *.rockstargames.com lookup to the loopback so any ROS or
    // download host the literal patch list missed still reaches our server.
    if (hostname && reinterpret_cast<std::uintptr_t>(hostname) >= 0x10000 && endsWithRockstar(hostname)) {
        if (addr) {
            auto* bytes = static_cast<std::uint8_t*>(addr);
            bytes[0] = 127; bytes[1] = 0; bytes[2] = 0; bytes[3] = 1;
            logHost("dns redirect rockstar", hostname);
            return 0;
        }
    }
    logHost("dns", hostname);
    if (!g_trampolineResolver) return -1;
    return g_trampolineResolver(rid, hostname, addr, timeout, retry, flags);
}

bool isLoopbackName(const char* hostname) {
    if (!hostname) return false;
    const char* loopback[] = {"127.0.0.1", "localhost"};
    for (const char* candidate : loopback) {
        std::size_t i = 0;
        while (candidate[i] != '\0' && hostname[i] != '\0') {
            if (lowerAscii(hostname[i]) != lowerAscii(candidate[i])) break;
            ++i;
        }
        if (candidate[i] == '\0' &&
            (hostname[i] == '\0' || hostname[i] == ':' || hostname[i] == '/')) {
            return true;
        }
    }
    return false;
}

extern "C" int lsoHookCreateConnection(int templateId, const char* serverName, const char* scheme,
                                       uint16_t port, int isEnableKeepalive) {
    logHost("http connect host", serverName);
    if (!g_trampolineCreateConnectionHost) return -1;
    // ROS endpoints reached through the host/scheme/port form (rather
    // than a full URL) never saw the binary string patches: their host
    // arrives as a runtime argument. Pin every rockstar (or already
    // loopback) destination to the plain-HTTP loopback server — this is
    // also what makes the fallback port work, since the connection port
    // is rewritten here instead of trusting the game's 443.
    if (serverName && reinterpret_cast<std::uintptr_t>(serverName) >= 0x10000 &&
        (endsWithRockstar(serverName) || isLoopbackName(serverName))) {
        logHost("http connect rewrite", serverName);
        return g_trampolineCreateConnectionHost(templateId, "127.0.0.1", "http",
                                                static_cast<uint16_t>(localServerPort()),
                                                isEnableKeepalive);
    }
    return g_trampolineCreateConnectionHost(templateId, serverName, scheme, port, isEnableKeepalive);
}

extern "C" int lsoHookCreateRequest(int connId, int method, const char* path, unsigned long long contentLength) {
    logHost("http request path", path);
    if (!g_trampolineCreateRequestPath) return -1;
    return g_trampolineCreateRequestPath(connId, method, path, contentLength);
}

bool g_installedResolver = false;
bool g_installedCreateConnectionHost = false;
bool g_installedCreateRequestPath = false;

void installNetHooks(void* resolverStartNtoa, void* httpCreateConnection, void* httpCreateRequest) {
    if (resolverStartNtoa && !g_installedResolver) {
        void* trampoline = installDetour(resolverStartNtoa,
                                         reinterpret_cast<void*>(&lsoHookResolverNtoa),
                                         "sceNetResolverStartNtoa");
        if (trampoline) {
            g_trampolineResolver = reinterpret_cast<ResolverNtoaFn>(trampoline);
            g_installedResolver = true;
        }
    }
    if (httpCreateConnection && !g_installedCreateConnectionHost) {
        void* trampoline = installDetour(httpCreateConnection,
                                         reinterpret_cast<void*>(&lsoHookCreateConnection),
                                         "sceHttpCreateConnection");
        if (trampoline) {
            g_trampolineCreateConnectionHost = reinterpret_cast<CreateConnectionFn>(trampoline);
            g_installedCreateConnectionHost = true;
        }
    }
    if (httpCreateRequest && !g_installedCreateRequestPath) {
        void* trampoline = installDetour(httpCreateRequest,
                                         reinterpret_cast<void*>(&lsoHookCreateRequest),
                                         "sceHttpCreateRequest");
        if (trampoline) {
            g_trampolineCreateRequestPath = reinterpret_cast<CreateRequestFn>(trampoline);
            g_installedCreateRequestPath = true;
        }
    }
}

// Attempts the loopback redirect on a stack copy of the destination
// (the caller's sockaddr may live in read-only memory). Returns true when
// `copy` holds a rewritten address the hook must pass to the trampoline
// instead of the original.
bool redirectedCopy(const void* address, unsigned int length,
                    uint8_t* copy, unsigned int copySize, unsigned int& useLength) {
    if (!address || length < 8 || length > copySize ||
        reinterpret_cast<std::uintptr_t>(address) < 0x10000) {
        return false;
    }
    std::memcpy(copy, address, length);
    if (!redirectSockaddrIn(copy, length, static_cast<uint16_t>(localServerPort()))) {
        return false;
    }
    useLength = length;
    return true;
}

void logSockaddr(const char* tag, const void* address, unsigned int length) {
    if (!address || length < 8 || reinterpret_cast<std::uintptr_t>(address) < 0x10000) return;
    const auto* b = static_cast<const uint8_t*>(address);
    const unsigned port = (static_cast<unsigned>(b[2]) << 8) | b[3];
    log(std::string(tag) + " ip=" + std::to_string(b[4]) + "." + std::to_string(b[5]) + "." +
        std::to_string(b[6]) + "." + std::to_string(b[7]) + ":" + std::to_string(port));
}

// ---- Raw socket path (the game's own ROS / download client) ----

namespace {

using ResolverMultiFn = int (*)(int rid, const char* hostname, void* records, unsigned int numRecords,
                                int timeout, int retry, int flags);
using NetConnectFn = int (*)(int socketId, const void* address, unsigned int addressLength);

ResolverMultiFn g_trampolineResolverMulti = nullptr;
NetConnectFn g_trampolineNetConnect = nullptr;

} // namespace

extern "C" int lsoHookResolverMulti(int rid, const char* hostname, void* records, unsigned int numRecords,
                                    int timeout, int retry, int flags) {
    logHost("dns multi", hostname);
    // The records buffer layout is not described by the SDK headers bundled
    // with the toolchain, so a fabricated answer could corrupt the game's
    // resolver state. Hosts that slip past the string patches are caught
    // one layer down instead: sceNetConnect/libc connect rewrite ports
    // 80/443 to the loopback (see lsoHookNetConnect). Log loudly so a
    // missed host is visible in the boot log.
    if (hostname && reinterpret_cast<std::uintptr_t>(hostname) >= 0x10000 &&
        endsWithRockstar(hostname)) {
        log("dns multi rockstar host (connect-level redirect will catch it)");
    }
    if (!g_trampolineResolverMulti) return -1;
    return g_trampolineResolverMulti(rid, hostname, records, numRecords, timeout, retry, flags);
}

extern "C" int lsoHookNetConnect(int socketId, const void* address, unsigned int addressLength) {
    logSockaddr("connect", address, addressLength);
    if (!g_trampolineNetConnect) return -1;
    // Last-resort redirect: ROS endpoints reached via a hard-coded IP, a
    // DNS answer the resolver hook missed, or a leftover https port (443)
    // all land here. Ports 80/443 are rewritten to the loopback server;
    // everything else (P2P, telemetry to other services) passes through.
    uint8_t copy[64];
    unsigned int useLength = addressLength;
    if (redirectedCopy(address, addressLength, copy, sizeof(copy), useLength)) {
        logSockaddr("connect redirected", copy, useLength);
        return g_trampolineNetConnect(socketId, copy, useLength);
    }
    return g_trampolineNetConnect(socketId, address, addressLength);
}

bool g_installedResolverMulti = false;
bool g_installedNetConnect = false;

void installSocketHooks(void* resolverMultiRecords, void* netConnect) {
    if (resolverMultiRecords && !g_installedResolverMulti) {
        void* trampoline = installDetour(resolverMultiRecords,
                                         reinterpret_cast<void*>(&lsoHookResolverMulti),
                                         "sceNetResolverStartNtoaMultipleRecords");
        if (trampoline) {
            g_trampolineResolverMulti = reinterpret_cast<ResolverMultiFn>(trampoline);
            g_installedResolverMulti = true;
        }
    }
    if (netConnect && !g_installedNetConnect) {
        void* trampoline = installDetour(netConnect,
                                         reinterpret_cast<void*>(&lsoHookNetConnect),
                                         "sceNetConnect");
        if (trampoline) {
            g_trampolineNetConnect = reinterpret_cast<NetConnectFn>(trampoline);
            g_installedNetConnect = true;
        }
    }
}

// ---- libc-level raw transport (the game's own HTTP-over-sockets) ----

namespace {

using LibcSendFn = long (*)(int socketId, const void* buffer, unsigned long length, int flags);
using LibcConnectFn = int (*)(int socketId, const void* address, unsigned int addressLength);

LibcSendFn g_trampolineLibcSend = nullptr;
LibcConnectFn g_trampolineLibcConnect = nullptr;

void logHttpRequest(const void* buffer, unsigned long length) {
    if (!buffer || reinterpret_cast<std::uintptr_t>(buffer) < 0x10000 || length < 4) return;
    const auto* b = static_cast<const uint8_t*>(buffer);
    const bool isGet = b[0] == 'G' && b[1] == 'E' && b[2] == 'T' && b[3] == ' ';
    const bool isPost = length >= 5 && b[0] == 'P' && b[1] == 'O' && b[2] == 'S' && b[3] == 'T' && b[4] == ' ';
    const bool isHead = b[0] == 'H' && b[1] == 'E' && b[2] == 'A' && b[3] == 'D';
    if (!isGet && !isPost && !isHead) return;
    std::string text;
    const unsigned long limit = length < 380 ? length : 380;
    for (unsigned long i = 0; i < limit; ++i) {
        const char c = static_cast<char>(b[i]);
        if (c == '\r' || c == '\n') {
            if (text.size() < 340) text += " | ";
        } else {
            text.push_back((c >= 0x20 && c <= 0x7E) ? c : '.');
        }
    }
    log("send http: " + text);
}

} // namespace

extern "C" long lsoHookLibcSend(int socketId, const void* buffer, unsigned long length, int flags) {
    logHttpRequest(buffer, length);
    if (!g_trampolineLibcSend) return -1;
    return g_trampolineLibcSend(socketId, buffer, length, flags);
}

extern "C" int lsoHookLibcConnect(int socketId, const void* address, unsigned int addressLength) {
    logSockaddr("libc connect", address, addressLength);
    if (!g_trampolineLibcConnect) return -1;
    // Same last-resort redirect as sceNetConnect (see lsoHookNetConnect):
    // the game's own HTTP-over-sockets stack connects through libc.
    uint8_t copy[64];
    unsigned int useLength = addressLength;
    if (redirectedCopy(address, addressLength, copy, sizeof(copy), useLength)) {
        logSockaddr("libc connect redirected", copy, useLength);
        return g_trampolineLibcConnect(socketId, copy, useLength);
    }
    return g_trampolineLibcConnect(socketId, address, addressLength);
}

bool g_installedLibcSend = false;
bool g_installedLibcConnect = false;

void installRawNetHooks(void* libcSend, void* libcConnect) {
    if (libcSend && !g_installedLibcSend) {
        void* trampoline = installDetour(libcSend,
                                         reinterpret_cast<void*>(&lsoHookLibcSend),
                                         "send");
        if (trampoline) {
            g_trampolineLibcSend = reinterpret_cast<LibcSendFn>(trampoline);
            g_installedLibcSend = true;
        }
    }
    if (libcConnect && !g_installedLibcConnect) {
        void* trampoline = installDetour(libcConnect,
                                         reinterpret_cast<void*>(&lsoHookLibcConnect),
                                         "connect");
        if (trampoline) {
            g_trampolineLibcConnect = reinterpret_cast<LibcConnectFn>(trampoline);
            g_installedLibcConnect = true;
        }
    }
}

} // namespace lso::ps4

#endif // __ORBIS__
