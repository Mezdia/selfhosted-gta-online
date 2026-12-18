#pragma once

#include <string>

namespace lso::notify {

// PS4 system-notification helper (the standard toast that appears in the
// top-right corner, same channel GoldHEN uses). Host builds print to stderr
// instead so tests stay quiet.
void systemMessage(const std::string& text);

// Fired once when the game completes its first online ticket (i.e. it entered
// the local online mode); re-armed on SignOut so re-entering online re-notifies.
void onlineConnected();
void resetOnlineConnected();

} // namespace lso::notify
