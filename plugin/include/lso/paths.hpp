#pragma once

#include <string>

namespace lso::paths {

// Runtime storage layout. On console everything lives under /data/lso; the
// test harness overrides the root with a temp directory.
void setRoot(const std::string& root); // host/test override
std::string root();

std::string database();      // root + /store/lso.db
std::string logFile();       // root + /lso.log
std::string iniFile();       // root + /lso.ini
std::string contentDir();    // root + /content
std::string tunablesDir();   // contentDir + /tunables
std::string staticDir();     // contentDir + /static
std::string statsSeedFile(); // contentDir + /stats/stat_lookup.jsonl
std::string ugcSeedFile();   // contentDir + /ugc/mission_metadata.jsonl
std::string savesDir();      // root + /store/saves
std::string ugcDir();        // root + /store/ugc
std::string p2pDir();        // root + /store/p2p
std::string statsDir();      // root + /store/stats

void ensureDirs();

} // namespace lso::paths
