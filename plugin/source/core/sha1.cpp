#include "lso/sha1.hpp"

namespace lso {

namespace {

inline uint32_t rotateLeft(uint32_t value, uint32_t count) {
    return (value << count) | (value >> (32 - count));
}

void processBlock(const uint8_t* block, uint32_t state[5]) {
    uint32_t w[80];
    for (int index = 0; index < 16; ++index) {
        w[index] = (static_cast<uint32_t>(block[index * 4]) << 24) |
                   (static_cast<uint32_t>(block[index * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[index * 4 + 2]) << 8) |
                   static_cast<uint32_t>(block[index * 4 + 3]);
    }
    for (int index = 16; index < 80; ++index) {
        w[index] = rotateLeft(w[index - 3] ^ w[index - 8] ^ w[index - 14] ^ w[index - 16], 1);
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];

    for (int index = 0; index < 80; ++index) {
        uint32_t f;
        uint32_t k;
        if (index < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999;
        } else if (index < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1;
        } else if (index < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDC;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6;
        }
        const uint32_t temp = rotateLeft(a, 5) + f + e + k + w[index];
        e = d;
        d = c;
        c = rotateLeft(b, 30);
        b = a;
        a = temp;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

} // namespace

std::vector<uint8_t> sha1Digest(const uint8_t* data, std::size_t size) {
    uint32_t state[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};

    std::size_t fullBlocks = size / 64;
    for (std::size_t index = 0; index < fullBlocks; ++index) {
        processBlock(data + index * 64, state);
    }

    uint8_t tail[128];
    std::size_t tailSize = size - fullBlocks * 64;
    for (std::size_t index = 0; index < tailSize; ++index) {
        tail[index] = data[fullBlocks * 64 + index];
    }
    tail[tailSize] = 0x80;
    ++tailSize;

    // Pad to 56 mod 64 then append the 64-bit big-endian bit length.
    const uint64_t bitLength = static_cast<uint64_t>(size) * 8;
    while (tailSize % 64 != 56) {
        tail[tailSize++] = 0x00;
    }
    for (int shift = 56; shift >= 0; shift -= 8) {
        tail[tailSize++] = static_cast<uint8_t>((bitLength >> shift) & 0xFF);
    }

    processBlock(tail, state);
    if (tailSize > 64) {
        processBlock(tail + 64, state);
    }

    std::vector<uint8_t> digest(20);
    for (int index = 0; index < 5; ++index) {
        digest[index * 4] = static_cast<uint8_t>(state[index] >> 24);
        digest[index * 4 + 1] = static_cast<uint8_t>(state[index] >> 16);
        digest[index * 4 + 2] = static_cast<uint8_t>(state[index] >> 8);
        digest[index * 4 + 3] = static_cast<uint8_t>(state[index]);
    }
    return digest;
}

std::vector<uint8_t> sha1Digest(const std::string& text) {
    return sha1Digest(reinterpret_cast<const uint8_t*>(text.data()), text.size());
}

} // namespace lso
