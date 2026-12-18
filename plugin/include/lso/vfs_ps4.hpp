#pragma once

namespace lso::db {

// On ORBIS, registers the "lso-ps4" VFS backed by sceKernel file APIs with a
// process-global mutex (no fcntl locking on console). A no-op on host builds,
// where SQLite's default OS VFS is used.
void installPs4Vfs();

} // namespace lso::db
