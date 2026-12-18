#include "lso/notify.hpp"

#include <cstdio>
#include <cstring>

#if defined(__ORBIS__)
#include <orbis/libkernel.h>
#endif

namespace lso::notify {

namespace {
bool g_connectedNotified = false;
}

void systemMessage(const std::string& text) {
#if defined(__ORBIS__)
    // Official toast path (GoldHEN_Plugins_Repository common/plugin_common.c,
    // after OSM's PS4-Notify): libkernel's sceKernelSendNotificationRequest
    // with the SDK's own OrbisNotificationRequest layout. No sysmodule
    // loading involved — libkernel is present in every game process, and the
    // struct/sysmodule-id guesswork of the previous sceSysUtil path
    // (docs/remaining-work.md §3) goes away entirely.
    OrbisNotificationRequest request;
    std::memset(&request, 0, sizeof(request));
    request.type = NotificationRequest;
    request.targetId = -1;
    request.useIconImageUri = 0;
    std::strncpy(request.message, text.c_str(), sizeof(request.message) - 1);
    sceKernelSendNotificationRequest(0, &request, sizeof(request), 0);
#else
    std::fprintf(stderr, "[lso][notify] %s\n", text.c_str());
#endif
}

void onlineConnected() {
    if (g_connectedNotified) return;
    g_connectedNotified = true;
    systemMessage("Los Santos Online: connected to the local server");
}

void resetOnlineConnected() {
    g_connectedNotified = false;
}

} // namespace lso::notify
