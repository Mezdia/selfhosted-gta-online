#pragma once

#include <string>
#include <vector>

#include "lso/pattern.hpp"

namespace lso {

struct DescriptorPattern {
    std::string name;
    std::string text;
    Pattern compiled;
};

struct DescriptorPatch {
    std::string name;
    std::string find;
    std::string replace;
};

struct HostStringPatch {
    std::string find;
    std::string replace;
};

struct VersionDescriptor {
    std::string appVer;
    std::string buildId;
    std::string moduleName;
    std::string status;
    std::string notes;
    std::string certPattern;
    std::vector<DescriptorPattern> patterns;
    std::vector<DescriptorPatch> patches;
    std::vector<HostStringPatch> hostStrings;
    // URL scheme rewrites ("https://" -> "http://") applied after host
    // strings, letting the loopback server speak plain HTTP.
    std::vector<HostStringPatch> schemeStrings;
};

VersionDescriptor parseDescriptor(const std::string& jsonText);

} // namespace lso
