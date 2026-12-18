#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace lso {

std::string normalizeVersion(const std::string& value);
std::string parseSfoAppVersion(const uint8_t* data, std::size_t size);
bool descriptorMatchesAppVer(const std::string& descriptorVersion, const std::string& appVersion);

} // namespace lso
