#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include "lso/descriptor.hpp"
#include "lso/patch.hpp"
#include "lso/ps4.hpp"

int main() {
    uint8_t hostBuffer[64] = {};
    const std::string originalHost = "prod.ros.rockstargames.com";
    std::memcpy(hostBuffer, originalHost.data(), originalHost.size());

    const std::vector<lso::HostStringPatch> hostPatches = {
        {originalHost, "{{DOMAIN}}"},
    };
    const std::size_t hostPatched = lso::ps4::applyHostStrings(
        hostBuffer,
        sizeof(hostBuffer),
        hostPatches,
        "ps4.local"
    );
    if (hostPatched != 1 || std::string(reinterpret_cast<char*>(hostBuffer)) != "ps4.local") {
        std::cerr << "host patch test failed\n";
        return 1;
    }

    // Longest-first ordering: the short hostname is a substring of the longer
    // one; patching it first used to mangle the longer entry.
    {
        const std::string longHost = "prod.ros.rockstargames.com";
        std::string image = "GET https://" + longHost + "/path";
        std::vector<uint8_t> buffer(256, 0);
        std::memcpy(buffer.data(), image.data(), image.size());

        const std::vector<lso::HostStringPatch> orderingPatches = {
            {"ros.rockstargames.com", "{{DOMAIN}}"},   // substring — must run LAST
            {longHost, "{{DOMAIN}}"},
        };
        const std::size_t patched = lso::ps4::applyHostStrings(
            buffer.data(), buffer.size(), orderingPatches, "127.0.0.1:20862");
        const std::string result(reinterpret_cast<char*>(buffer.data()));
        // Longest-first invariant: the long entry consumes the only
        // occurrence (the short hostname exists solely as its substring),
        // so exactly one replacement happens and the URL survives whole,
        // port suffix and path included. (The previous assertion demanded
        // patched >= 2 plus an impossible index equality; it never ran —
        // the test was gated to non-Windows hosts — and could not pass
        // under correct longest-first semantics.)
        if (patched != 1 || result != "GET https://127.0.0.1:20862/path") {
            std::cerr << "host ordering test failed: " << result << " (patched=" << patched << ")\n";
            return 1;
        }
    }

    // Scheme strings rewrite https:// -> http:// after the hosts are patched.
    {
        std::string image = "https://ros.rockstargames.com/gta5/11/gameservices";
        std::vector<uint8_t> buffer(128, 0);
        std::memcpy(buffer.data(), image.data(), image.size());

        const std::vector<lso::HostStringPatch> hostRewrites = {
            {"ros.rockstargames.com", "127.0.0.1"},
        };
        const std::vector<lso::HostStringPatch> schemeRewrites = {
            {"https://", "http://"},
        };
        lso::ps4::applyHostStrings(buffer.data(), buffer.size(), hostRewrites, "127.0.0.1");
        const std::size_t schemePatched = lso::ps4::applySchemeStrings(
            buffer.data(), buffer.size(), schemeRewrites);
        const std::string result(reinterpret_cast<char*>(buffer.data()));
        if (schemePatched != 1 || result != "http://127.0.0.1/gta5/11/gameservices") {
            std::cerr << "scheme patch test failed: " << result << "\n";
            return 1;
        }
    }

    // Wildcard pass must also rewrite hosts embedded in full URLs (the old
    // code skipped anything followed by '/'), preserving path and query —
    // and must consume an explicit :port instead of doubling it.
    {
        std::string image = "https://ps-gta5-prod.ros.rockstargames.com:443/gta5/11?x=1";
        std::vector<uint8_t> buffer(256, 0);
        std::memcpy(buffer.data(), image.data(), image.size());
        const std::size_t patched = lso::ps4::applyRockstarHostStrings(
            buffer.data(), buffer.size(), "127.0.0.1:20862");
        const std::string result(reinterpret_cast<char*>(buffer.data()));
        if (patched != 1 || result != "https://127.0.0.1:20862/gta5/11?x=1") {
            std::cerr << "wildcard url-embedded host test failed: " << result << "\n";
            return 1;
        }
    }

    // Runtime URL rewriting (the libSceHttp hook path): rockstar hosts land
    // on the loopback server speaking plain HTTP; unrelated hosts and
    // already-correct URLs pass through untouched.
    {
        std::string out;
        if (!lso::rewriteRosUrl("https://prod.ros.rockstargames.com/gta5/11/gameservices/auth.asmx/CreateTicketNp3", 20862, out) ||
            out != "http://127.0.0.1:20862/gta5/11/gameservices/auth.asmx/CreateTicketNp3") {
            std::cerr << "url rewrite (fallback port) failed: " << out << "\n";
            return 1;
        }
        if (!lso::rewriteRosUrl("https://ros.rockstargames.com:443/gta5/11", 80, out) ||
            out != "http://127.0.0.1/gta5/11") {
            std::cerr << "url rewrite (port 80) failed: " << out << "\n";
            return 1;
        }
        if (lso::rewriteRosUrl("https://auth.playstation.net/foo", 80, out)) {
            std::cerr << "url rewrite must leave non-rockstar hosts alone\n";
            return 1;
        }
        if (lso::rewriteRosUrl("http://127.0.0.1/gta5/11", 80, out)) {
            std::cerr << "url rewrite must leave correct loopback URLs alone\n";
            return 1;
        }
        if (!lso::rewriteRosUrl("HTTPS://PROD.ROS.ROCKSTARGAMES.COM/gta5/11", 80, out) ||
            out != "http://127.0.0.1/gta5/11") {
            std::cerr << "url rewrite (case-insensitive) failed: " << out << "\n";
            return 1;
        }
    }

    // Connect-time redirect: BSD sockaddr_in destinations on ports 80/443
    // are pinned to the loopback server; other ports/families pass through.
    {
        uint8_t addr[16] = {16, 2, 0x01, 0xBB, 93, 184, 216, 34}; // 443 to a public IP
        if (!lso::redirectSockaddrIn(addr, sizeof(addr), 20862) ||
            addr[2] != 0x51 || addr[3] != 0x7E || // 20862 big-endian
            addr[4] != 127 || addr[5] != 0 || addr[6] != 0 || addr[7] != 1) {
            std::cerr << "sockaddr redirect (443) failed\n";
            return 1;
        }
        if (lso::redirectSockaddrIn(addr, sizeof(addr), 20862)) {
            std::cerr << "sockaddr redirect must be idempotent on loopback:20862\n";
            return 1;
        }
        uint8_t p2p[16] = {16, 2, 0x6B, 0x03, 10, 0, 0, 5}; // port 27491
        if (lso::redirectSockaddrIn(p2p, sizeof(p2p), 80)) {
            std::cerr << "sockaddr redirect must leave non-80/443 ports alone\n";
            return 1;
        }
        uint8_t v6[16] = {16, 10, 0x01, 0xBB, 1, 2, 3, 4}; // AF_INET6 family
        if (lso::redirectSockaddrIn(v6, sizeof(v6), 80)) {
            std::cerr << "sockaddr redirect must leave non-IPv4 families alone\n";
            return 1;
        }
    }

    const std::vector<lso::DescriptorPatch> bytePatches = {
        {"60fps_patch", "90 90", "CC CC"},
        {"compat_patch", "90 90", "CC CC"},
    };

    uint8_t code[] = {0x90, 0x90};
    const std::size_t applied = lso::ps4::applyBytePatches(
        code,
        sizeof(code),
        bytePatches,
        false,
        true
    );
    if (applied != 1 || code[0] != 0xCC || code[1] != 0xCC) {
        std::cerr << "compat byte patch test failed\n";
        return 1;
    }

    uint8_t untouched[] = {0x90, 0x90};
    const std::size_t skipped = lso::ps4::applyBytePatches(
        untouched,
        sizeof(untouched),
        bytePatches,
        false,
        false
    );
    if (skipped != 0 || untouched[0] != 0x90 || untouched[1] != 0x90) {
        std::cerr << "patch gating test failed\n";
        return 1;
    }

    // The 1.57 descriptor must parse with the schemeStrings extension.
    {
        const lso::VersionDescriptor descriptor = lso::parseDescriptor(
            "{\"appVer\":\"1.57\",\"status\":\"validated\",\"schemeStrings\":"
            "[{\"find\":\"https://\",\"replace\":\"http://\"}],\"hostStrings\":[]}");
        if (descriptor.schemeStrings.size() != 1 ||
            descriptor.schemeStrings[0].find != "https://") {
            std::cerr << "descriptor schemeStrings test failed\n";
            return 1;
        }
    }

    std::cout << "plugin patch helpers passed\n";
    return 0;
}
