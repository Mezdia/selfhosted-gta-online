#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "lso/descriptor.hpp"

namespace lso::ps4 {

struct ModuleRange {
    uint8_t* base = nullptr;
    std::size_t size = 0;
};

bool readFile(const std::string& path, std::vector<uint8_t>& out);
bool writeFile(const std::string& path, const uint8_t* data, std::size_t size);
// Open/close probe (no content read): used to distinguish "app0 missing"
// from "sce_sys restricted" during boot diagnostics. Logs the open errno.
bool fileExists(const std::string& path);
std::string readTextFile(const std::string& path);
bool makeWritable(void* address, std::size_t size);
// All mapped segments of the game's eboot module (RX text/rodata + RW data).
// Host/URL string literals can live in any segment, so every patch operation
// must span all of them — searching only segment 0 missed most host strings.
std::vector<ModuleRange> findGameModuleSegments();

// The loopback port the embedded server actually bound (80 normally, the
// fallback port when 80 was taken). The network hooks read it to rewrite
// outbound destinations (host/scheme/port) for hosts that were built at
// runtime and therefore never existed as patchable literals. Set once at
// boot by module_start right after the server binds.
void setLocalServerPort(int port);
int localServerPort();

// Diagnostic + hook arming for the network layer: inventory the loaded
// modules, resolve the libSceHttp/libSceNet/libc exports via sceKernelDlsym,
// and install the inline hooks. Idempotent and safe to poll: returns true
// once the networking modules are present and every resolvable hook has
// been installed; false while they are still loading (modules appear lazily
// as the game initializes networking). `verbose` controls the boot-log
// chatter — the boot poller passes false and logs only the outcome.
bool armHooks(bool verbose);
void logModuleInventory();

// P1: install inline-detour hooks on libSceHttp URL entry points (logs every
// real request URL the game issues). Fail-closed: refuses unknown prologues.
void installHttpHooks(void* createRequestWithUrl, void* createConnectionWithUrl);

// P1/P2: hook the network resolver (and the host/path HTTP variants) so every
// DNS lookup is visible, and any *.rockstargames.com lookup resolves to the
// loopback — catching ROS/download hosts the string patch list missed.
void installNetHooks(void* resolverStartNtoa, void* httpCreateConnection, void* httpCreateRequest);

// P1: hook the raw socket path the game's own ROS/download client uses — the
// multi-record resolver (DNS hostnames) and sceNetConnect (destinations).
void installSocketHooks(void* resolverMultiRecords, void* netConnect);

// P1: hook libc-level send/connect (the game's custom transport) to capture
// the exact HTTP request line + Host header of every outbound request.
void installRawNetHooks(void* libcSend, void* libcConnect);

// NP status gates: force the PSN sign-in state / reachability / Plus
// entitlement answers the game consults before starting the online flow
// (sceNpGetState -> SignedIn, reachability -> Reachable, sceNpCheckPlus ->
// authorized), with identity fallbacks when the offline profile has no NP
// account. This is the hook-level equivalent of patching the game's
// is_safe_to_progress gate: no PSN session is ever required.
void installNpHooks(void* getState, void* getNpReachabilityState, void* hasSignedUp,
                    void* checkPlus, void* pollAsync, void* waitAsync,
                    void* getAccountIdA, void* getOnlineId,
                    void* managerIntGetSigninState, void* checkNpAvailabilityA,
                    void* managerIntGetPlusMemberTypeNB);

// NP state-callback delivery: games learn sign-in transitions from
// callbacks fired inside sceNpCheckCallback, not from polling. These
// hooks capture each registration and deliver one synthetic
// SignedIn/Reachable event from the game's own CheckCallback call;
// sceNpIsPlusMember / sceNpGetNpId / async reachability are forced too.
void installNpCallbackHooks(void* registerState, void* registerStateA, void* registerToolkit,
                            void* unregisterState, void* unregisterStateA, void* unregisterToolkit,
                            void* registerReachability, void* unregisterReachability,
                            void* checkCallback, void* checkCallbackForLib,
                            void* isPlusMember, void* getNpId, void* checkReachability);

// NP authorization codes (libSceNpAuth): the ROS ticket needs a PSN auth
// code; answer locally with the LSO-LOCAL-AUTH sentinel the embedded
// server recognizes (authNp.cpp), so CreateTicketNp3 auto-issues offline.
void installNpAuthHooks(void* createRequest, void* createAsyncRequest,
                        void* getAuthorizationCode, void* getAuthorizationCodeA,
                        void* getAuthorizationCodeV3, void* getIdToken, void* getIdTokenA,
                        void* getIdTokenV3, void* pollAsync, void* waitAsync);

// UserService sign-in (libSceUserService): synthetic LOGIN event for
// GetEvent pollers and signed-in answers for direct sign-in queries.
void installUserServiceHooks(void* getEvent, void* getSigninState, void* isLoggedIn,
                             void* getNpAccountId);
std::string consoleId();

void log(const std::string& message);

// Allocation-free logging for boot diagnostics: writes the literal through
// direct syscalls (fixed buffer, no heap, no formatting). The boot evidence
// path must itself be unable to fault.
void logRaw(const char* text);
// Same, with a small decimal value appended (e.g. "fd="), still no heap.
void logTag(const char* tag, long value);

std::size_t applyHostStrings(
    uint8_t* base,
    std::size_t size,
    const std::vector<HostStringPatch>& patches,
    const std::string& domain
);

// URL scheme rewrites (https -> http) applied after host strings.
std::size_t applySchemeStrings(
    uint8_t* base,
    std::size_t size,
    const std::vector<HostStringPatch>& patches
);

// Wildcard pass: find every standalone "<sub>.rockstargames.com" hostname in
// the module and rewrite it to the loopback domain. Covers auth/ban/telemetry
// hosts the finite descriptor list missed; only null-terminated hostnames are
// touched (URLs and prose strings are skipped). Each unique hostname is logged.
std::size_t applyRockstarHostStrings(
    uint8_t* base,
    std::size_t size,
    const std::string& domain
);

std::size_t applyBytePatches(
    uint8_t* base,
    std::size_t size,
    const std::vector<DescriptorPatch>& patches,
    bool enable60Fps,
    bool enableCompat
);

std::string requestAuthCode(const std::string& serverHost, uint16_t serverPort, const std::string& consoleId, const std::string& credentialToken, const std::string& appVersion);
bool installAuthInjectionHook(const std::string& authCode);

} // namespace lso::ps4
