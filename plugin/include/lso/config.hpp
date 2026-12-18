#pragma once

#include <cstdint>
#include <string>

namespace lso {

struct Config {
    std::string serverHost = "127.0.0.1";
    uint16_t serverPort = 80;
    bool useHttps = false;
    std::string pinnedCertPath = "/data/lso/tls.cer";
    std::string authMode = "local";
    std::string enrollmentFile = "/data/lso/enrollment.txt";
    std::string deviceCredentialFile = "/data/lso/device.txt";
    bool enable60Fps = false;
    bool enableCompat = true;
    bool allowUnverified = false;
    bool relayAuto = true;
    std::string relayHost;
    uint16_t relayPort = 0;
    std::string descriptorDir = "/data/lso/versions";
    std::string logLevel = "info";
    // Boot.appver override: when the plugin cannot open /app0 (sandbox
    // permissions vary by firmware/GoldHEN build), the APP_VER comes from
    // here instead of /app0/sce_sys/param.sfo. Empty = read param.sfo.
    std::string appVersionOverride;

    // Self-contained runtime additions: the embedded server binds the loopback
    // and falls back to an uncommon port when the preferred one is busy.
    uint16_t listenPort = 80;
    uint16_t fallbackListenPort = 20862;
    std::string runtimeRoot = "/data/lso";
};

Config parseConfig(const std::string& text);

} // namespace lso
