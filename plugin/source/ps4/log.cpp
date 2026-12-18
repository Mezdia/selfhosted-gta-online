#include "lso/ps4.hpp"

#include <cstdio>

#if defined(__ORBIS__)
#include <orbis/libkernel.h>
#endif

namespace lso::ps4 {

#if defined(__ORBIS__)

namespace {

// Diagnostic log path: after the console's forced power-off, FTP reads of
// pre-existing files (lso.log included) serve stale data while directory
// metadata updates normally. A never-before-used file name reads back
// truthfully, so boot evidence goes here until the filesystem state is
// trusted again.
constexpr const char* kLogPath = "/data/lso/boot.log";

// Allocation-free logging core: fixed buffer, direct syscalls, no heap, no
// stdio, no formatting machinery. The logger carries the boot evidence, so
// it must never become the crash site itself.
void logRawBuffer(const char* text, std::size_t length) {
    if (length > 2000) length = 2000; // keep room for the newline
    char line[2048];
    for (std::size_t i = 0; i < length; ++i) line[i] = text[i];
    line[length] = '\n';

    // O_RDWR | O_CREAT | O_APPEND — without O_APPEND every reopen truncated
    // to a single line.
    const int fd = sceKernelOpen(kLogPath, 0x0002 | 0x0200 | 0x0008, 0666);
    if (fd >= 0) {
        sceKernelWrite(fd, line, length + 1);
        sceKernelClose(fd);
    }
    line[length] = '\0';
    sceKernelDebugOutText(0, line);
}

} // namespace

void logRaw(const char* text) {
    std::size_t length = 0;
    while (text[length] != '\0' && length < 2000) ++length;
    logRawBuffer(text, length);
}

void logTag(const char* tag, long value) {
    char line[256];
    std::size_t cursor = 0;
    while (tag[cursor] != '\0' && cursor < 200) {
        line[cursor] = tag[cursor];
        ++cursor;
    }
    line[cursor++] = '=';
    char digits[24];
    int count = 0;
    unsigned long magnitude = value < 0 ? static_cast<unsigned long>(-(value + 1)) + 1UL
                                        : static_cast<unsigned long>(value);
    do {
        digits[count++] = static_cast<char>('0' + (magnitude % 10));
        magnitude /= 10;
    } while (magnitude != 0 && count < 20);
    if (value < 0) line[cursor++] = '-';
    while (count > 0) line[cursor++] = digits[--count];
    line[cursor] = '\0';
    logRawBuffer(line, cursor);
}

#endif

void log(const std::string& message) {
#if defined(__ORBIS__)
    logRawBuffer(message.data(), message.size());
#else
    std::fprintf(stderr, "[lso] %s\n", message.c_str());
#endif
}

} // namespace lso::ps4
