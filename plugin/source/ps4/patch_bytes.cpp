#include "lso/ps4.hpp"

#include "lso/patch.hpp"

namespace lso::ps4 {

std::size_t applyBytePatches(
    uint8_t* base,
    std::size_t size,
    const std::vector<DescriptorPatch>& patches,
    bool enable60Fps,
    bool enableCompat
) {
    if (!base) return 0;

    std::size_t applied = 0;
    for (const DescriptorPatch& patch : patches) {
        if (patch.name.find("60fps") != std::string::npos && !enable60Fps) {
            log("byte patch skipped by config: " + patch.name);
            continue;
        }
        if (patch.name.find("compat") != std::string::npos && !enableCompat) {
            log("byte patch skipped by config: " + patch.name);
            continue;
        }
        if (applyHexPatch(base, size, patch.find, patch.replace)) {
            log("byte patch applied: " + patch.name);
            applied += 1;
        } else {
            log("byte patch target not found: " + patch.name);
        }
    }
    return applied;
}

} // namespace lso::ps4
