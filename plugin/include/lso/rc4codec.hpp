#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace lso::rc4codec {

// Byte-exact port of the reference ROS RC4 codec (server/src/utils/rc4Encryption).
// Requests are encrypted by the game and decrypted with decryptMessage(); the
// server encrypts responses with encryptMessage(). For payloads that fit inside
// a single 1024-byte block the two functions are exact inverses, mirroring the
// reference implementation.

using Bytes = std::vector<uint8_t>;

// Continuous RC4 stream cipher (RC4Jorby in the reference).
Bytes cipher(const Bytes& key, const Bytes& data);
Bytes cipher(const std::string& key, const Bytes& data);

// Encrypts a plaintext response into the ROS wire format:
// preamble(16) | RC4(size32BE) | per-1024-block: RC4(block) | sha1(block||hashKey)
Bytes encryptMessage(const Bytes& plaintext, const std::string& sessionKeyBase64, const std::string& platform);

// Client-side request encryption (what the game sends):
// preamble(16) | RC4(payload) | per-1024-block sha1 trailer — no block-size
// field in the stream.
Bytes encryptRequestMessage(const Bytes& plaintext, const std::string& sessionKeyBase64,
                            const std::string& platform);

// Decrypts an encrypted REQUEST body (client wire: preamble | RC4 blocks with
// sha1 trailers | payload carries no size field).
Bytes decryptMessage(const Bytes& wire, const std::string& sessionKeyBase64, const std::string& platform);

// Decrypts a RESPONSE wire (server format): preamble | RC4(size32BE | blocks
// with sha1 trailers). Returns sizeField || payload, matching the reference
// decryptor's output shape (its simplified continuous-stream version is exact
// only for payloads under one 1024-byte block; this one handles every size).
Bytes decryptResponseMessage(const Bytes& wire, const std::string& sessionKeyBase64,
                             const std::string& platform);

// Supported platform key names (uppercase); unknown names fall back to "PCROS"
// exactly like the reference.
bool isKnownPlatform(const std::string& platform);

// Recovers the client's 16-byte session key directly from a request preamble
// (preamble = originalKey ^ xorKey ^ sessionKey). Lets the server encrypt its
// reply so the client can decode it even when the server never tracked the
// session (pre-auth / cached-account requests). Returns empty for wires
// shorter than the preamble.
Bytes recoverRequestSessionKey(const Bytes& wire, const std::string& platform);

// Diagnostic probe: try plausible stream-key derivations against a live request
// and report which one yields urlencoded-looking text. labelOut = winning name,
// "plain" when the wire is already a form, or "none". Returns the candidate
// index, 100 for plaintext, or -1 when nothing matched.
int probeRequestKey(const Bytes& wire, const std::string& platform, std::string& labelOut);

} // namespace lso::rc4codec
