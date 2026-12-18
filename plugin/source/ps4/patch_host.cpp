#include "lso/ps4.hpp"

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#include "lso/patch.hpp"

namespace lso::ps4 {

namespace {

std::string expandDomain(const std::string& value, const std::string& domain) {
    const std::string token = "{{DOMAIN}}";
    const auto position = value.find(token);
    if (position == std::string::npos) return value;
    std::string expanded = value;
    expanded.replace(position, token.size(), domain);
    return expanded;
}

} // namespace

std::size_t applyHostStrings(
    uint8_t* base,
    std::size_t size,
    const std::vector<HostStringPatch>& patches,
    const std::string& domain
) {
    if (!base) return 0;

    // Longest find-first: short hostnames are substrings of longer ones
    // ("ros.rockstargames.com" inside "prod.ros.rockstargames.com"); patching
    // the short one first would mangle the longer entries before their own
    // patch ran.
    std::vector<const HostStringPatch*> ordered;
    ordered.reserve(patches.size());
    for (const HostStringPatch& patch : patches) {
        ordered.push_back(&patch);
    }
    std::sort(ordered.begin(), ordered.end(), [](const HostStringPatch* a, const HostStringPatch* b) {
        if (a->find.size() != b->find.size()) return a->find.size() > b->find.size();
        return a->find < b->find;
    });

    std::size_t total = 0;
    for (const HostStringPatch* patch : ordered) {
        const std::string replacement = expandDomain(patch->replace, domain);
        if (replacement.size() > patch->find.size()) {
            log("host patch skipped (replacement longer than original): " + patch->find);
            continue;
        }
        // Shrink-aware replacement: host literals sit inside full URLs as
        // well as standalone, and zero-padding would sever the URL path.
        const std::size_t count = replaceStringShrink(
            base,
            size,
            patch->find,
            replacement
        );
        if (count > 0) {
            log("host patched: " + patch->find + " -> " + replacement);
            total += count;
        } else {
            log("host string not found: " + patch->find);
        }
    }
    return total;
}

std::size_t applySchemeStrings(
    uint8_t* base,
    std::size_t size,
    const std::vector<HostStringPatch>& patches
) {
    if (!base) return 0;

    std::size_t total = 0;
    for (const HostStringPatch& patch : patches) {
        if (patch.replace.size() > patch.find.size()) {
            log("scheme patch skipped (replacement longer than original): " + patch.find);
            continue;
        }
        // Shrink-aware for the same reason: "https://" -> "http://" must
        // compact the rest of the URL instead of inserting a NUL after it.
        const std::size_t count = replaceStringShrink(base, size, patch.find, patch.replace);
        if (count > 0) {
            log("scheme patched: " + patch.find + " -> " + patch.replace);
            total += count;
        }
    }
    return total;
}

std::size_t applyRockstarHostStrings(
    uint8_t* base,
    std::size_t size,
    const std::string& domain
) {
    if (!base || size == 0 || domain.empty()) return 0;

    static constexpr char kNeedle[] = "rockstargames.com";
    constexpr std::size_t kNeedleLen = sizeof(kNeedle) - 1;

    auto isHostChar = [](uint8_t c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9') || c == '.' || c == '-';
    };

    std::vector<std::string> seen;
    std::size_t patches = 0;
    std::size_t i = 0;
    while (i + kNeedleLen <= size) {
        bool match = true;
        for (std::size_t k = 0; k < kNeedleLen; ++k) {
            if (base[i + k] != static_cast<uint8_t>(kNeedle[k])) { match = false; break; }
        }
        if (!match) { ++i; continue; }

        // Walk left to the start of the dotted hostname.
        std::size_t start = i;
        while (start > 0 && isHostChar(base[start - 1])) --start;
        const std::size_t end = i + kNeedleLen;

        // Two real forms exist in the module:
        //  - standalone: a null-terminated hostname table entry;
        //  - URL-embedded: followed by '/', ':', '?' or '#' inside a full
        //    URL string ("https://host:443/path"). The old code skipped
        //    these, leaving real ROS endpoints resolving to Rockstar.
        // Anything else (prose mentioning the domain) is left untouched.
        const bool standalone = (end < size) && base[end] == 0;
        const bool embedded = end < size &&
            (base[end] == '/' || base[end] == ':' || base[end] == '?' || base[end] == '#');

        // The span replaced by `domain`: the hostname, plus an explicit
        // ":port" when present — the domain already encodes the correct
        // loopback port (or none for port 80), so keeping the game's port
        // (usually 443) would double it or misdirect the connection.
        std::size_t spanEnd = end;
        if (embedded && base[end] == ':') {
            std::size_t cursor = end + 1;
            while (cursor < size && base[cursor] >= '0' && base[cursor] <= '9') ++cursor;
            spanEnd = cursor;
        }

        if (seen.size() < 80) {
            std::string host(reinterpret_cast<const char*>(base + start), end - start);
            bool duplicate = false;
            for (const std::string& entry : seen) {
                if (entry == host) { duplicate = true; break; }
            }
            if (!duplicate) {
                seen.push_back(host);
                log(std::string("module host: ") + host +
                    (standalone ? " [patched: standalone]"
                     : embedded ? " [patched: url-embedded]"
                                : " [skipped: prose]"));
            }
        }

        std::size_t resume = end;
        if ((standalone || embedded) && (spanEnd - start) >= domain.size()) {
            if (standalone) {
                std::memcpy(base + start, domain.data(), domain.size());
                std::memset(base + start + domain.size(), 0, (spanEnd - start) - domain.size());
                ++patches;
            } else {
                // URL-embedded: compact the string (same rule as
                // replaceStringShrink) so the path/query survives. Only
                // shrink — the domain never exceeds a rockstar hostname.
                constexpr std::size_t kMaxStringScan = 4096;
                const std::size_t scanEnd = std::min(size, spanEnd + kMaxStringScan);
                std::size_t terminator = spanEnd;
                while (terminator < scanEnd && base[terminator] != 0) ++terminator;
                if (terminator < scanEnd) {
                    const std::size_t delta = (spanEnd - start) - domain.size();
                    std::memcpy(base + start, domain.data(), domain.size());
                    if (delta != 0) {
                        std::memmove(base + start + domain.size(), base + spanEnd,
                                     (terminator - spanEnd) + 1);
                    }
                    ++patches;
                    resume = start + domain.size(); // continue past the replacement
                }
            }
        }
        i = resume;
    }
    return patches;
}

} // namespace lso::ps4
