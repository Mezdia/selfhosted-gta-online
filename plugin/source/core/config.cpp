#include "lso/config.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>

namespace lso {

namespace {

std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return "";
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char character) {
        return static_cast<char>(std::tolower(character));
    });
    return value;
}

bool parseBool(const std::string& value, bool fallback) {
    const std::string normalized = lower(trim(value));
    if (normalized == "1" || normalized == "true" || normalized == "yes" || normalized == "on") {
        return true;
    }
    if (normalized == "0" || normalized == "false" || normalized == "no" || normalized == "off") {
        return false;
    }
    return fallback;
}

uint16_t parsePort(const std::string& value, uint16_t fallback) {
    // Manual port of the previous std::stoi-based parse (leading sign, digit
    // prefix, overflow/garbage → fallback): keeps std::stoi's locale-bound
    // exception machinery out of the boot path.
    const std::string trimmed = trim(value);
    std::size_t cursor = 0;
    bool negative = false;
    if (cursor < trimmed.size() && (trimmed[cursor] == '+' || trimmed[cursor] == '-')) {
        negative = trimmed[cursor] == '-';
        ++cursor;
    }
    if (cursor >= trimmed.size() || trimmed[cursor] < '0' || trimmed[cursor] > '9') {
        return fallback;
    }
    long port = 0;
    while (cursor < trimmed.size() && trimmed[cursor] >= '0' && trimmed[cursor] <= '9') {
        port = port * 10 + (trimmed[cursor] - '0');
        if (port > 65535) return fallback;
        ++cursor;
    }
    if (negative) port = -port;
    if (port <= 0 || port > 65535) return fallback;
    return static_cast<uint16_t>(port);
}

std::string unquote(std::string value) {
    value = trim(value);
    if (value.size() >= 2 && value.front() == '"' && value.back() == '"') {
        return value.substr(1, value.size() - 2);
    }
    return value;
}

} // namespace

Config parseConfig(const std::string& text) {
    Config config;
    std::string section;

    // Line-by-line split without std::istringstream — the stream/locale
    // machinery is not worth pulling into the ORBIS boot path; std::getline
    // split on '\n' and the trim below already ate '\r' the same way.
    std::size_t cursor = 0;
    while (cursor <= text.size()) {
        std::size_t newline = text.find('\n', cursor);
        const bool lastLine = newline == std::string::npos;
        std::string line = lastLine ? text.substr(cursor) : text.substr(cursor, newline - cursor);
        cursor = lastLine ? text.size() + 1 : newline + 1;

        line = trim(line);
        if (line.empty() || line[0] == ';' || line[0] == '#') continue;

        if (line.front() == '[' && line.back() == ']') {
            section = lower(trim(line.substr(1, line.size() - 2)));
            continue;
        }

        const auto equals = line.find('=');
        if (equals == std::string::npos) continue;

        const std::string key = lower(trim(line.substr(0, equals)));
        const std::string value = trim(line.substr(equals + 1));
        const std::string fullKey = section.empty() ? key : section + "." + key;

        if (fullKey == "server.host") config.serverHost = unquote(value);
        else if (fullKey == "server.port") config.serverPort = parsePort(value, config.serverPort);
        else if (fullKey == "server.usehttps") config.useHttps = parseBool(value, config.useHttps);
        else if (fullKey == "server.pinnedcertpath") config.pinnedCertPath = unquote(value);
        else if (fullKey == "auth.mode") config.authMode = unquote(value);
        else if (fullKey == "auth.enrollmentfile") config.enrollmentFile = unquote(value);
        else if (fullKey == "auth.devicecredentialfile") config.deviceCredentialFile = unquote(value);
        else if (fullKey == "patch.enable60fps") config.enable60Fps = parseBool(value, config.enable60Fps);
        else if (fullKey == "patch.enablecompat") config.enableCompat = parseBool(value, config.enableCompat);
        else if (fullKey == "patch.allowunverified") config.allowUnverified = parseBool(value, config.allowUnverified);
        else if (fullKey == "relay.auto") config.relayAuto = parseBool(value, config.relayAuto);
        else if (fullKey == "relay.host") config.relayHost = unquote(value);
        else if (fullKey == "relay.port") config.relayPort = parsePort(value, config.relayPort);
        else if (fullKey == "version.descriptordir") config.descriptorDir = unquote(value);
        else if (fullKey == "log.level") config.logLevel = unquote(value);
        else if (fullKey == "server.listenport") config.listenPort = parsePort(value, config.listenPort);
        else if (fullKey == "server.fallbacklistenport") config.fallbackListenPort = parsePort(value, config.fallbackListenPort);
        else if (fullKey == "runtime.root") config.runtimeRoot = unquote(value);
        else if (fullKey == "boot.appver") config.appVersionOverride = unquote(value);
        else throw std::invalid_argument("unknown configuration key: " + fullKey);
    }

    return config;
}

} // namespace lso
