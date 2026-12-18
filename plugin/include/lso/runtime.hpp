#pragma once

#include <cstdint>
#include <string>

struct sqlite3;

namespace lso::runtime {

// Process-wide runtime configuration (single console, loopback server).
struct Config {
    std::string pepper = "lso-local-secret";
    std::string bindAddress = "127.0.0.1";
    int primaryPort = 80;    // preferred port on console
    int fallbackPort = 20862; // uncommon non-colliding fallback
    std::string cloudKey = "8G8S9JuEPa3kp74FNQWxnJ5BXJXZN1NFCiaRRNWaARU=";
    int ticketTtlSeconds = 3600;
    int authCodeTtlSeconds = 300;
    std::string gameBuildDefault = "latest";
    std::string consoleId;
};

Config& config();

// Opens/migrates/seeds the database and provisions the local console identity.
// Safe to call once at boot; returns false when the runtime cannot start.
bool init();

sqlite3* db();

// --- crypto/session helpers (ports of the reference services) ---

std::string hashSecret(const std::string& value);

struct SessionMaterial {
    std::string sessionId;
    std::string sessionKey;
    std::string sessionTicket;
    std::string ticket;
    std::string scAuthToken;
};

SessionMaterial generateSessionMaterial();

// Revokes prior tickets, rotates session material on the user row, and inserts
// an AuthTicket row. Returns false on database failure.
bool issueUserSession(const std::string& userId, const std::string& consoleId,
                      const std::string& gameVersion, const std::string& ipAddress,
                      SessionMaterial& out);

struct ResolvedSession {
    bool ok = false;
    std::string reason; // unknown / missing / revoked / expired / mismatch
    std::string userId;
    std::string rockstarId;
    std::string sessionKey;
    std::string nickname;
    std::string blueSphereAccountId;
    std::string gameVersion;
    bool banned = false;
};

// Port of resolveSession(): looks up the user by SessionTicket and validates
// the AuthTicket row (revocation + expiry + ownership).
ResolvedSession resolveSession(const std::string& sessionTicket);

// --- randomness (console-safe) ---
void fillRandomBytes(uint8_t* out, std::size_t count);
std::string randomTokenBase64Url(std::size_t bytes);
std::string randomNumericId(int length);
std::string generateRockstarId();

// Ensures a ConsoleIdentity + local user exist for the configured console and
// returns the local user id (creating it on first boot).
bool ensureLocalUser(std::string& outUserId);

// Upserts the ActivePlayer last-seen row on every authenticated request
// (port of the reference middleware's ActivePlayer upsert).
void touchActivePlayer(const std::string& rockstarId, const std::string& platform);

// Shared console-id normalization (alphanumerics only, max 24 chars) so every
// auth path addresses the same ConsoleIdentity row.
std::string sanitizeConsoleId(const std::string& consoleId);

} // namespace lso::runtime
