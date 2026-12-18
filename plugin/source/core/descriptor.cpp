#include "lso/descriptor.hpp"

#include <stdexcept>
#include <utility>

#include "lso/hex.hpp"
#include "lso/json.hpp"

namespace lso {

VersionDescriptor parseDescriptor(const std::string& jsonText) {
    const json::Value root = json::parse(jsonText);
    if (root.type != json::Type::Object) {
        throw std::runtime_error("descriptor root must be an object");
    }

    VersionDescriptor descriptor;

    const std::string* appVer = root.getString("appVer");
    if (!appVer) throw std::runtime_error("descriptor is missing appVer");
    descriptor.appVer = *appVer;

    if (const std::string* buildId = root.getString("buildId")) descriptor.buildId = *buildId;
    if (const std::string* moduleName = root.getString("moduleName")) descriptor.moduleName = *moduleName;
    if (const std::string* status = root.getString("status")) descriptor.status = *status;
    if (const std::string* notes = root.getString("notes")) descriptor.notes = *notes;
    if (const std::string* certPattern = root.getString("certPattern")) {
        descriptor.certPattern = *certPattern;
        if (!certPattern->empty()) parsePattern(*certPattern);
    }

    if (const std::vector<json::Value>* patterns = root.getArray("patterns")) {
        for (const json::Value& value : *patterns) {
            const std::string* name = value.getString("name");
            const std::string* pattern = value.getString("pattern");
            if (!name || !pattern) {
                throw std::runtime_error("each pattern needs name and pattern");
            }
            DescriptorPattern entry;
            entry.name = *name;
            entry.text = *pattern;
            entry.compiled = parsePattern(*pattern);
            descriptor.patterns.push_back(std::move(entry));
        }
    }

    if (const std::vector<json::Value>* patches = root.getArray("patches")) {
        for (const json::Value& value : *patches) {
            const std::string* name = value.getString("name");
            const std::string* find = value.getString("find");
            const std::string* replace = value.getString("replace");
            if (!name || !find || !replace) {
                throw std::runtime_error("each byte patch needs name, find, and replace");
            }
            const auto findBytes = hexToBytes(*find);
            const auto replaceBytes = hexToBytes(*replace);
            if (findBytes.size() != replaceBytes.size() || findBytes.empty()) {
                throw std::runtime_error("byte patch find/replace must have equal non-zero length");
            }
            descriptor.patches.push_back({*name, *find, *replace});
        }
    }

    if (const std::vector<json::Value>* strings = root.getArray("hostStrings")) {
        for (const json::Value& value : *strings) {
            const std::string* find = value.getString("find");
            const std::string* replace = value.getString("replace");
            if (!find || !replace) {
                throw std::runtime_error("each host string needs find and replace");
            }
            descriptor.hostStrings.push_back({*find, *replace});
        }
    }

    if (const std::vector<json::Value>* strings = root.getArray("schemeStrings")) {
        for (const json::Value& value : *strings) {
            const std::string* find = value.getString("find");
            const std::string* replace = value.getString("replace");
            if (!find || !replace) {
                throw std::runtime_error("each scheme string needs find and replace");
            }
            descriptor.schemeStrings.push_back({*find, *replace});
        }
    }

    return descriptor;
}

} // namespace lso
