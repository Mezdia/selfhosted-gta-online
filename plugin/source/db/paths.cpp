#include "lso/paths.hpp"

#if defined(__ORBIS__)
#include <orbis/libkernel.h>
#elif defined(_WIN32)
#include <direct.h>
#define LSO_MKDIR(path) _mkdir(path)
#else
#include <sys/stat.h>
#define LSO_MKDIR(path) mkdir(path, 0777)
#endif

#include <cstdlib>

namespace lso::paths {

namespace {

#if defined(__ORBIS__)
constexpr const char* kDefaultRoot = "/data/lso";
#else
constexpr const char* kDefaultRoot = "lso-runtime"; // host development root
#endif

std::string g_root = kDefaultRoot;

} // namespace

void setRoot(const std::string& root) {
    g_root = root;
}

std::string root() {
    return g_root;
}

std::string database() {
    return g_root + "/store/lso.db";
}

std::string logFile() {
    return g_root + "/lso.log";
}

std::string iniFile() {
    return g_root + "/lso.ini";
}

std::string contentDir() {
    return g_root + "/content";
}

std::string tunablesDir() {
    return g_root + "/content/tunables";
}

std::string staticDir() {
    return g_root + "/content/static";
}

std::string statsSeedFile() {
    return g_root + "/content/stats/stat_lookup.jsonl";
}

std::string ugcSeedFile() {
    return g_root + "/content/ugc/mission_metadata.jsonl";
}

std::string savesDir() {
    return g_root + "/store/saves";
}

std::string ugcDir() {
    return g_root + "/store/ugc";
}

std::string p2pDir() {
    return g_root + "/store/p2p";
}

std::string statsDir() {
    return g_root + "/store/stats";
}

void ensureDirs() {
    // Keep the strings alive for the whole loop; c_str() into temporaries in
    // an initializer would dangle.
    const std::string directories[] = {
        g_root,
        g_root + "/store",
        g_root + "/store/saves",
        g_root + "/store/ugc",
        g_root + "/store/p2p",
        g_root + "/store/stats",
        g_root + "/content",
        g_root + "/content/tunables",
        g_root + "/content/static",
        g_root + "/content/stats",
        g_root + "/content/ugc",
    };
    for (const std::string& directory : directories) {
#if defined(__ORBIS__)
        sceKernelMkdir(directory.c_str(), 0777);
#else
        LSO_MKDIR(directory.c_str());
#endif
    }
}

} // namespace lso::paths
