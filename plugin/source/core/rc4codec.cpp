#include "lso/rc4codec.hpp"

#include "lso/b64.hpp"
#include "lso/sha1.hpp"

#include <cstring>

namespace lso::rc4codec {

namespace {

// The platform master keys are public constants shipped with the game; they are
// reproduced here from the reference implementation to stay wire-compatible.
const char* const kPlatformKeys[] = {
    "XBOX360",
    "C/FFY6D50f1j+m267/o9iVRYYRbp+m1HquNEOF5FzXQpZ+3XrPq24fre+6XLlF1vH8PUoCElN7KsMdOc7N8hvDg=",
    "PS3",
    "C4AaRpadRR2hApFvyl6fJDHShJIa/K76qSPt+2wTcox6C4Yn2X82ubbT79Rg/Ci2bTedR/1PzOaYMWM0TLT82m0=",
    "PS4",
    "C6i91R73oCD3qt1kUh0UIkDTu3Su5Qa7/r74q5ohUj1UxX/yQz7qB8a4y2TXfCMxqJo31tOPuZJMwG3jupDl7rs=",
    "PCROS",
    "C4pWJwWIKGUxcHd69eGl2AOwH2zrmzZAoQeHfQFcMelybd32QFw9s10px6k0o75XZeB5YsI9Q9TdeuRgdbvKsxc=",
    "XBOXONE",
    "CzNMuF1g9qTpMaAkczKPCFNicASIHUuvUw8932yltFRG3jfTB/t5OKaI3rDiuwVH35yMDfUmykmxxzEzXIDg44g=",
    "PS5",
    "C/Fy+j2heWO5DN+RPsxtLu48wf+B+vgtLGNpHY57leZG28I5Ier9QhjfrgYNk56Pv7y1mm7ungBC++aE0Du8JRM=",
};

constexpr std::size_t kPreambleSize = 16;
constexpr std::size_t kBlockSize = 1024;
constexpr std::size_t kHashSize = 20;

struct PlatformMaterial {
    Bytes rc4Key;   // master key [1, 33)
    Bytes xorKey;   // http key [33, 49), decrypted with rc4Key
    Bytes hashKey;  // salt [49, end), decrypted with rc4Key
};

PlatformMaterial platformMaterial(const std::string& platform) {
    std::string keyText;
    for (std::size_t index = 0; index < (sizeof(kPlatformKeys) / sizeof(kPlatformKeys[0])); index += 2) {
        if (platform == kPlatformKeys[index]) {
            keyText = kPlatformKeys[index + 1];
            break;
        }
    }
    if (keyText.empty()) {
        // The reference falls back to the PCROS key for unknown platforms
        // ("PC" in the original maps to the same constant).
        for (std::size_t index = 0; index < (sizeof(kPlatformKeys) / sizeof(kPlatformKeys[0])); index += 2) {
            if (std::strcmp(kPlatformKeys[index], "PCROS") == 0) {
                keyText = kPlatformKeys[index + 1];
                break;
            }
        }
    }

    const Bytes platformKey = base64Decode(keyText);
    PlatformMaterial material;
    material.rc4Key = Bytes(platformKey.begin() + 1, platformKey.begin() + 33);
    const Bytes encryptedXor(platformKey.begin() + 33, platformKey.begin() + 49);
    material.xorKey = cipher(material.rc4Key, encryptedXor);
    const Bytes encryptedHash(platformKey.begin() + 49, platformKey.end());
    material.hashKey = cipher(material.rc4Key, encryptedHash);
    return material;
}

std::string resolvePlatform(const std::string& platform) {
    if (platform.empty()) return "PCROS";
    if (platform == "PC") return "PCROS";
    return platform;
}

Bytes sessionKeyBytes(const std::string& sessionKeyBase64) {
    if (sessionKeyBase64.empty()) return {};
    return base64Decode(sessionKeyBase64);
}

void appendBe32(Bytes& out, uint32_t value) {
    out.push_back(static_cast<uint8_t>((value >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((value >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(value & 0xFF));
}

} // namespace

Bytes cipher(const Bytes& key, const Bytes& data) {
    uint8_t state[256];
    for (int index = 0; index < 256; ++index) {
        state[index] = static_cast<uint8_t>(index);
    }

    int j = 0;
    for (int i = 0; i < 256; ++i) {
        j = (j + state[i] + key[static_cast<std::size_t>(i) % key.size()]) & 0xFF;
        const uint8_t swap = state[i];
        state[i] = state[j];
        state[j] = swap;
    }

    int x = 0;
    j = 0;
    Bytes output(data.size());
    for (std::size_t index = 0; index < data.size(); ++index) {
        x = (x + 1) & 0xFF;
        j = (j + state[x]) & 0xFF;
        const uint8_t swap = state[x];
        state[x] = state[j];
        state[j] = swap;
        output[index] = data[index] ^ state[(state[x] + state[j]) & 0xFF];
    }
    return output;
}

Bytes cipher(const std::string& key, const Bytes& data) {
    return cipher(Bytes(key.begin(), key.end()), data);
}

namespace {

// Shared preamble/key derivation for both wire directions.
struct EncryptContext {
    Bytes originalKey;
    Bytes encryptedKey;
    PlatformMaterial material;
};

EncryptContext makeEncryptContext(const std::string& sessionKeyBase64, const std::string& platformIn) {
    EncryptContext context;
    context.material = platformMaterial(resolvePlatform(platformIn));
    const Bytes sessionKey = sessionKeyBytes(sessionKeyBase64);

    // originalKey[i] = i + 1, transmitted as originalKey ^ xorKey ^ sessionKey.
    context.originalKey.assign(kPreambleSize, 0);
    context.encryptedKey.assign(kPreambleSize, 0);
    for (std::size_t index = 0; index < kPreambleSize; ++index) {
        context.originalKey[index] = static_cast<uint8_t>(index + 1);
        context.encryptedKey[index] = static_cast<uint8_t>(index + 1);
    }
    for (std::size_t index = 0; index < kPreambleSize; ++index) {
        context.encryptedKey[index] ^= context.material.xorKey[index];
    }
    if (!sessionKey.empty()) {
        for (std::size_t index = 0; index < kPreambleSize; ++index) {
            context.encryptedKey[index] ^= sessionKey[index % sessionKey.size()];
        }
    }
    return context;
}

// Splices the sha1 trailers after each ciphertext block.
void appendHashedBlocks(Bytes& wire, const Bytes& continuous, const PlatformMaterial& material,
                        std::size_t streamOffset, std::size_t payloadSize) {
    std::size_t written = 0;
    while (written < payloadSize) {
        const std::size_t chunkSize = (payloadSize - written) < kBlockSize ? (payloadSize - written) : kBlockSize;
        const std::size_t streamStart = streamOffset + written;
        wire.insert(wire.end(),
                    continuous.begin() + streamStart,
                    continuous.begin() + streamStart + chunkSize);

        // sha1(encryptedBlock || hashKey)
        Bytes hashInput;
        hashInput.reserve(chunkSize + material.hashKey.size());
        hashInput.insert(hashInput.end(), continuous.begin() + streamStart, continuous.begin() + streamStart + chunkSize);
        hashInput.insert(hashInput.end(), material.hashKey.begin(), material.hashKey.end());
        const Bytes digest = sha1Digest(hashInput);
        wire.insert(wire.end(), digest.begin(), digest.end());

        written += chunkSize;
    }
}

} // namespace

Bytes encryptMessage(const Bytes& plaintext, const std::string& sessionKeyBase64, const std::string& platformIn) {
    const EncryptContext context = makeEncryptContext(sessionKeyBase64, platformIn);

    Bytes wire;
    wire.reserve(kPreambleSize + 4 + plaintext.size() + ((plaintext.size() / kBlockSize) + 1) * kHashSize);
    wire.insert(wire.end(), context.encryptedKey.begin(), context.encryptedKey.end());

    // One continuous RC4 stream covers the 4-byte block-size field plus the
    // whole plaintext, exactly like the reference encryptor; sha1 trailers are
    // spliced in after each ciphertext block without disturbing the stream.
    Bytes sizeField;
    appendBe32(sizeField, static_cast<uint32_t>(kBlockSize));
    Bytes streamInput = sizeField;
    streamInput.insert(streamInput.end(), plaintext.begin(), plaintext.end());
    const Bytes continuous = cipher(context.originalKey, streamInput);

    wire.insert(wire.end(), continuous.begin(), continuous.begin() + 4);
    appendHashedBlocks(wire, continuous, context.material, 4, plaintext.size());

    return wire;
}

Bytes encryptRequestMessage(const Bytes& plaintext, const std::string& sessionKeyBase64,
                            const std::string& platformIn) {
    const EncryptContext context = makeEncryptContext(sessionKeyBase64, platformIn);

    Bytes wire;
    wire.reserve(kPreambleSize + plaintext.size() + ((plaintext.size() / kBlockSize) + 1) * kHashSize);
    wire.insert(wire.end(), context.encryptedKey.begin(), context.encryptedKey.end());

    // Client-side shape: the stream covers the payload only — no block-size
    // field — with sha1 trailers spliced after each block.
    const Bytes continuous = cipher(context.originalKey, plaintext);
    appendHashedBlocks(wire, continuous, context.material, 0, plaintext.size());
    return wire;
}

namespace {

// Continuous RC4 stream state so block gaps (sha1 trailers) do not reset the
// cipher, mirroring the reference's single RC4Jorby instance.
class Rc4Stream {
public:
    explicit Rc4Stream(const Bytes& key) {
        for (int index = 0; index < 256; ++index) {
            state_[index] = static_cast<uint8_t>(index);
        }
        int j = 0;
        for (int i = 0; i < 256; ++i) {
            j = (j + state_[i] + key[static_cast<std::size_t>(i) % key.size()]) & 0xFF;
            const uint8_t swap = state_[i];
            state_[i] = state_[j];
            state_[j] = swap;
        }
    }

    void crypt(const uint8_t* input, uint8_t* output, std::size_t size) {
        for (std::size_t index = 0; index < size; ++index) {
            x_ = (x_ + 1) & 0xFF;
            y_ = (y_ + state_[x_]) & 0xFF;
            const uint8_t swap = state_[x_];
            state_[x_] = state_[y_];
            state_[y_] = swap;
            output[index] = input[index] ^ state_[(state_[x_] + state_[y_]) & 0xFF];
        }
    }

private:
    uint8_t state_[256];
    int x_ = 0;
    int y_ = 0;
};

Bytes deriveKey(const Bytes& wire, const std::string& sessionKeyBase64, const PlatformMaterial& material) {
    // Reference decryptor (GTAEncryption.js RC4Decryptor): the client's stream
    // key is a per-session RANDOM key; it is transmitted as
    //   preamble = randomKey ^ xorKey ^ sessionKey
    // so the server recovers it with the SERVER-ISSUED session key:
    //   randomKey = preamble ^ xorKey ^ sessionKey
    // The session key comes from CreateTicketNp3 (the server issues and stores
    // it). Without it (pre-auth requests using a cached Rockstar session) the
    // payload cannot be decrypted — this matches the reference, not a bug.
    Bytes key(wire.begin(), wire.begin() + kPreambleSize);
    for (std::size_t index = 0; index < key.size(); ++index) {
        key[index] ^= material.xorKey[index];
    }
    const Bytes sessionKey = sessionKeyBytes(sessionKeyBase64);
    if (!sessionKey.empty()) {
        for (std::size_t index = 0; index < key.size(); ++index) {
            key[index] ^= sessionKey[index % sessionKey.size()];
        }
    }
    return key;
}

// Walks preamble + [ciphertext chunk | sha1]* blocks with one continuous RC4
// stream, keyed by an explicit key. With hasSizeField the first four decrypted
// bytes are the declared block size (server response format).
Bytes decryptWithExplicitKey(const Bytes& wire, const Bytes& key, bool hasSizeField) {
    if (wire.size() < kPreambleSize + kHashSize + (hasSizeField ? 4u : 0u)) return {};

    Rc4Stream stream(key);
    Bytes output;
    output.reserve(wire.size());
    std::size_t offset = kPreambleSize;

    if (hasSizeField) {
        uint8_t sizeField[4];
        stream.crypt(wire.data() + offset, sizeField, 4);
        output.insert(output.end(), sizeField, sizeField + 4);
        offset += 4;
    }

    while (offset < wire.size()) {
        const std::size_t remaining = wire.size() - offset;
        if (remaining <= kHashSize) break; // trailing garbage / malformed
        const std::size_t chunkSize = remaining - kHashSize < kBlockSize ? remaining - kHashSize : kBlockSize;
        const std::size_t before = output.size();
        output.resize(before + chunkSize);
        stream.crypt(wire.data() + offset, output.data() + before, chunkSize);
        offset += chunkSize + kHashSize;
    }
    return output;
}

// True when the bytes are entirely printable ASCII and contain '=' — the shape
// of an urlencoded form body. Distinguishes the real plaintext (correct key)
// from noise (wrong key).
bool looksLikeForm(const Bytes& data) {
    if (data.size() < 4) return false;
    bool hasEquals = false;
    for (uint8_t c : data) {
        if (c == '=') hasEquals = true;
        if (c < 0x20 || c > 0x7E) return false;
    }
    return hasEquals;
}

Bytes decryptBlockWire(const Bytes& wire, const std::string& sessionKeyBase64,
                       const std::string& platformIn, bool hasSizeField) {
    if (wire.size() < kPreambleSize + kHashSize + (hasSizeField ? 4u : 0u)) return {};

    const std::string platform = resolvePlatform(platformIn);
    const PlatformMaterial material = platformMaterial(platform);
    return decryptWithExplicitKey(wire, deriveKey(wire, sessionKeyBase64, material), hasSizeField);
}

} // namespace

Bytes decryptMessage(const Bytes& wire, const std::string& sessionKeyBase64, const std::string& platformIn) {
    return decryptBlockWire(wire, sessionKeyBase64, platformIn, false);
}

Bytes decryptResponseMessage(const Bytes& wire, const std::string& sessionKeyBase64,
                             const std::string& platformIn) {
    return decryptBlockWire(wire, sessionKeyBase64, platformIn, true);
}

bool isKnownPlatform(const std::string& platform) {
    for (std::size_t index = 0; index < (sizeof(kPlatformKeys) / sizeof(kPlatformKeys[0])); index += 2) {
        if (platform == kPlatformKeys[index]) return true;
    }
    return false;
}

Bytes recoverRequestSessionKey(const Bytes& wire, const std::string& platformIn) {
    if (wire.size() < kPreambleSize) return {};
    const PlatformMaterial material = platformMaterial(resolvePlatform(platformIn));
    Bytes sessionKey(kPreambleSize);
    // preamble = originalKey ^ xorKey ^ sessionKey
    //   => sessionKey = preamble ^ xorKey ^ originalKey
    for (std::size_t index = 0; index < kPreambleSize; ++index) {
        const uint8_t originalKey = static_cast<uint8_t>(index + 1);
        sessionKey[index] = static_cast<uint8_t>(wire[index] ^ material.xorKey[index] ^ originalKey);
    }
    return sessionKey;
}

int probeRequestKey(const Bytes& wire, const std::string& platformIn, std::string& labelOut) {
    labelOut = "none";
    if (wire.size() < kPreambleSize + kHashSize) return -1;
    if (looksLikeForm(wire)) {
        labelOut = "plain";
        return 100;
    }

    const PlatformMaterial material = platformMaterial(resolvePlatform(platformIn));
    const Bytes preamble(wire.begin(), wire.begin() + kPreambleSize);
    Bytes original(kPreambleSize);
    for (std::size_t index = 0; index < kPreambleSize; ++index) {
        original[index] = static_cast<uint8_t>(index + 1);
    }

    auto xorWith = [](const Bytes& a, const Bytes& b) {
        Bytes out(a.size());
        for (std::size_t index = 0; index < a.size(); ++index) {
            out[index] = static_cast<uint8_t>(a[index] ^ b[index % b.size()]);
        }
        return out;
    };

    Bytes platform16 = material.rc4Key;
    if (platform16.size() > kPreambleSize) platform16.resize(kPreambleSize);

    struct Candidate {
        const char* label;
        Bytes key;
    };
    std::vector<Candidate> candidates;
    candidates.push_back({"orig16", original});
    candidates.push_back({"pre^xor", xorWith(preamble, material.xorKey)});
    candidates.push_back({"recovered", xorWith(xorWith(preamble, material.xorKey), original)});
    candidates.push_back({"pre", preamble});
    candidates.push_back({"pre^orig", xorWith(preamble, original)});
    if (!platform16.empty()) {
        candidates.push_back({"platform16", platform16});
        candidates.push_back({"orig^platform16", xorWith(original, platform16)});
        candidates.push_back({"pre^xor^platform16", xorWith(xorWith(preamble, material.xorKey), platform16)});
    }
    candidates.push_back({"platform32", material.rc4Key});

    for (std::size_t index = 0; index < candidates.size(); ++index) {
        if (candidates[index].key.empty()) continue;
        const Bytes plain = decryptWithExplicitKey(wire, candidates[index].key, false);
        if (looksLikeForm(plain)) {
            labelOut = candidates[index].label;
            return static_cast<int>(index);
        }
    }
    return -1;
}

} // namespace lso::rc4codec
