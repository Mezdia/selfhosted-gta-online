#include <iostream>
#include <string>

#include "lso/ps4.hpp"

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "usage: auth_host_test <host> <port>\n";
        return 2;
    }

    const std::string authCode = lso::ps4::requestAuthCode(
        argv[1],
        static_cast<uint16_t>(std::stoi(argv[2])),
        "host-test-console",
        "host-test-credential",
        "1.57"
    );

    if (authCode != "host-test-code") {
        std::cerr << "unexpected auth code: " << authCode << "\n";
        return 1;
    }

    std::cout << "plugin auth HTTP client passed\n";
    return 0;
}
