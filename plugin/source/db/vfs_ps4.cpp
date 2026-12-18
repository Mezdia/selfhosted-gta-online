#include "lso/vfs_ps4.hpp"

#if defined(__ORBIS__)

#include <orbis/libkernel.h>

#include "lso/ps4.hpp"

#include <sqlite3.h>

#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

namespace lso::db {

namespace {

// SQLite VFS over the sceKernel file APIs. The console filesystem has no
// fcntl byte-range locking; SQLite runs inside one process with its own
// FULLMUTEX serialization, so a process-global mutex replaces OS locks.

constexpr const char* kVfsName = "lso-ps4";
constexpr const char* kDbPathPrefix = "/data/";

std::mutex g_ioMutex;

int orbisFlagsFromSqlite(int sqliteFlags) {
    if (sqliteFlags & SQLITE_OPEN_READONLY) return 0x0000; // O_RDONLY
    int flags = 0x0002;                                    // O_RDWR
    if (sqliteFlags & SQLITE_OPEN_CREATE) flags |= 0x0200; // O_CREAT
    return flags;
}

struct VfsFile {
    sqlite3_file base;
    int fd;
    std::string path;
};

// Forward declarations so the methods table can reference them.
int vfsClose(sqlite3_file*);
int vfsRead(sqlite3_file*, void*, int, sqlite3_int64);
int vfsWrite(sqlite3_file*, const void*, int, sqlite3_int64);
int vfsTruncate(sqlite3_file*, sqlite3_int64);
int vfsSync(sqlite3_file*, int);
int vfsFileSize(sqlite3_file*, sqlite3_int64*);
int vfsLock(sqlite3_file*, int);
int vfsUnlock(sqlite3_file*, int);
int vfsCheckReservedLock(sqlite3_file*, int*);
int vfsFileControl(sqlite3_file*, int, void*);
int vfsSectorSize(sqlite3_file*);
int vfsDeviceCharacteristics(sqlite3_file*);

// iVersion 1 table (13 entries) — no shm/fetch features are used; the
// process-global mutex replaces file locking.
const sqlite3_io_methods kIoMethods = {
    1,                          // iVersion
    vfsClose,
    vfsRead,
    vfsWrite,
    vfsTruncate,
    vfsSync,
    vfsFileSize,
    vfsLock,
    vfsUnlock,
    vfsCheckReservedLock,
    vfsFileControl,
    vfsSectorSize,
    vfsDeviceCharacteristics,
};

int vfsOpen(sqlite3_vfs*, const char* name, sqlite3_file* file, int flags, int*) {
    auto* handle = reinterpret_cast<VfsFile*>(file);
    std::memset(handle, 0, sizeof(*handle));
    handle->base.pMethods = nullptr;
    handle->fd = -1;

    // Never report success with null pMethods: SQLite would call through it.
    // Temp files are not needed by this schema (no temp tables / views).
    if (!name) return SQLITE_CANTOPEN;

    const std::lock_guard<std::mutex> lock(g_ioMutex);
    lso::ps4::log(std::string("vfs open: ") + name);
    const int fd = sceKernelOpen(name, orbisFlagsFromSqlite(flags), 0666);
    if (fd < 0) {
        lso::ps4::logTag("vfs open errno", fd);
        return SQLITE_CANTOPEN;
    }
    handle->fd = fd;
    handle->path = name;
    handle->base.pMethods = &kIoMethods;
    return SQLITE_OK;
}

int vfsClose(sqlite3_file* file) {
    auto* handle = reinterpret_cast<VfsFile*>(file);
    const std::lock_guard<std::mutex> lock(g_ioMutex);
    if (handle->fd >= 0) {
        sceKernelClose(handle->fd);
        handle->fd = -1;
    }
    handle->base.pMethods = nullptr;
    return SQLITE_OK;
}

int vfsRead(sqlite3_file* file, void* buffer, int amount, sqlite3_int64 offset) {
    auto* handle = reinterpret_cast<VfsFile*>(file);
    if (handle->fd < 0) return SQLITE_IOERR_READ;

    const std::lock_guard<std::mutex> lock(g_ioMutex);
    // Pread equivalent: seek, read, restore.
    const sqlite3_int64 saved = sceKernelLseek(handle->fd, 0, SEEK_CUR);
    if (sceKernelLseek(handle->fd, offset, SEEK_SET) < 0) return SQLITE_IOERR_READ;

    int total = 0;
    auto* out = static_cast<uint8_t*>(buffer);
    while (total < amount) {
        const int64_t read = static_cast<int64_t>(sceKernelRead(handle->fd, out + total, static_cast<std::size_t>(amount - total)));
        if (read < 0) {
            sceKernelLseek(handle->fd, saved, SEEK_SET);
            return SQLITE_IOERR_READ;
        }
        if (read == 0) break; // short read = EOF
        total += read;
    }
    sceKernelLseek(handle->fd, saved, SEEK_SET);

    if (total < amount) {
        std::memset(out + total, 0, static_cast<std::size_t>(amount - total));
        return SQLITE_IOERR_SHORT_READ;
    }
    return SQLITE_OK;
}

int vfsWrite(sqlite3_file* file, const void* buffer, int amount, sqlite3_int64 offset) {
    auto* handle = reinterpret_cast<VfsFile*>(file);
    if (handle->fd < 0) return SQLITE_IOERR_WRITE;

    const std::lock_guard<std::mutex> lock(g_ioMutex);
    const sqlite3_int64 saved = sceKernelLseek(handle->fd, 0, SEEK_CUR);
    if (sceKernelLseek(handle->fd, offset, SEEK_SET) < 0) return SQLITE_IOERR_WRITE;

    int total = 0;
    const auto* in = static_cast<const uint8_t*>(buffer);
    while (total < amount) {
        const int64_t written = static_cast<int64_t>(sceKernelWrite(handle->fd, in + total, static_cast<std::size_t>(amount - total)));
        if (written <= 0) {
            sceKernelLseek(handle->fd, saved, SEEK_SET);
            return SQLITE_IOERR_WRITE;
        }
        total += written;
    }
    sceKernelLseek(handle->fd, saved, SEEK_SET);
    return SQLITE_OK;
}

int vfsTruncate(sqlite3_file* file, sqlite3_int64 size) {
    auto* handle = reinterpret_cast<VfsFile*>(file);
    if (handle->fd < 0) return SQLITE_IOERR_TRUNCATE;
    const std::lock_guard<std::mutex> lock(g_ioMutex);
    if (sceKernelFtruncate(handle->fd, size) < 0) return SQLITE_IOERR_TRUNCATE;
    return SQLITE_OK;
}

int vfsSync(sqlite3_file*, int) {
    // The console flushes on close; nothing stronger is available (or needed
    // for a battery-backed single-user console).
    return SQLITE_OK;
}

int vfsFileSize(sqlite3_file* file, sqlite3_int64* outSize) {
    auto* handle = reinterpret_cast<VfsFile*>(file);
    if (handle->fd < 0) return SQLITE_IOERR;
    const std::lock_guard<std::mutex> lock(g_ioMutex);
    const sqlite3_int64 size = sceKernelLseek(handle->fd, 0, SEEK_END);
    if (size < 0) return SQLITE_IOERR;
    if (outSize) *outSize = size;
    return SQLITE_OK;
}

int vfsLock(sqlite3_file*, int) {
    return SQLITE_OK; // process-global mutex provides the serialization
}

int vfsUnlock(sqlite3_file*, int) {
    return SQLITE_OK;
}

int vfsCheckReservedLock(sqlite3_file*, int* outResult) {
    if (outResult) *outResult = 0;
    return SQLITE_OK;
}

int vfsFileControl(sqlite3_file*, int, void*) {
    return SQLITE_NOTFOUND;
}

int vfsSectorSize(sqlite3_file*) {
    return 4096;
}

int vfsDeviceCharacteristics(sqlite3_file*) {
    return 0;
}

int vfsDelete(sqlite3_vfs*, const char* name, int) {
    if (!name) return SQLITE_IOERR_DELETE;
    const std::lock_guard<std::mutex> lock(g_ioMutex);
    sceKernelUnlink(name);
    return SQLITE_OK;
}

int vfsAccess(sqlite3_vfs*, const char* name, int flags, int* outResult) {
    if (!name || !outResult) return SQLITE_OK;
    const std::lock_guard<std::mutex> lock(g_ioMutex);
    const int fd = sceKernelOpen(name, 0x0000, 0);
    *outResult = fd >= 0 ? 1 : 0;
    if (fd >= 0) sceKernelClose(fd);
    lso::ps4::log(std::string("vfs access: ") + name + (fd >= 0 ? " (exists)" : " (missing)"));
    (void)flags;
    return SQLITE_OK;
}

int vfsFullPathname(sqlite3_vfs*, const char* name, int outLength, char* out) {
    if (!name || !out || outLength <= 0) return SQLITE_OK;
    // Paths are already absolute on the console; copy verbatim.
    std::snprintf(out, static_cast<std::size_t>(outLength), "%s", name);
    lso::ps4::log(std::string("vfs fullpath: ") + name);
    return SQLITE_OK;
}

void* vfsDlOpen(sqlite3_vfs*, const char*) { return nullptr; }
void vfsDlError(sqlite3_vfs*, int, char*) {}
void (*vfsDlSym(sqlite3_vfs*, void*, const char*))(void) { return nullptr; }
void vfsDlClose(sqlite3_vfs*, void*) {}
int vfsRandomness(sqlite3_vfs*, int size, char* out) {
    if (!out || size <= 0) return 0;
    const uint64_t now = sceKernelGetProcessTime();
    std::memcpy(out, &now, static_cast<std::size_t>(size) > sizeof(now) ? sizeof(now) : static_cast<std::size_t>(size));
    return size;
}
int vfsSleep(sqlite3_vfs*, int microseconds) {
    sceKernelSleep(0);
    (void)microseconds;
    return microseconds;
}
int vfsCurrentTimeInt64(sqlite3_vfs*, sqlite3_int64* out) {
    if (out) {
        // Unix epoch seconds -> milliseconds (SQLite julian day 2440587.5).
        const uint64_t now = sceKernelGetProcessTime();
        (void)now;
        *out = 0; // runtime queries use POSIX time directly; keep a constant
    }
    return SQLITE_OK;
}
int vfsCurrentTime(sqlite3_vfs*, double* out) {
    if (out) *out = 2440587.5;
    return SQLITE_OK;
}
int vfsGetLastError(sqlite3_vfs*, int, char*) {
    return SQLITE_OK;
}

sqlite3_vfs g_vfs = {
    3,                     // iVersion
    sizeof(VfsFile),       // szOsFile
    512,                   // mxPathname
    nullptr,               // pNext
    kVfsName,              // zName
    nullptr,               // pAppData
    vfsOpen,
    vfsDelete,
    vfsAccess,
    vfsFullPathname,
    vfsDlOpen,
    vfsDlError,
    vfsDlSym,
    vfsDlClose,
    vfsRandomness,
    vfsSleep,
    vfsCurrentTime,
    vfsGetLastError,
    vfsCurrentTimeInt64,
    nullptr,               // xSetSystemCall
    nullptr,               // xGetSystemCall
    nullptr,               // xNextSystemCall
};

} // namespace

// VFS registration must happen OUTSIDE sqlite3_initialize. sqlite3_vfs_register
// re-enters sqlite3_initialize, which calls the sqlite3_os_init hook below; a
// registration from inside that hook re-entered installPs4Vfs's own static
// initializer mid-construction and the recursive __cxa_guard acquire aborted
// the boot thread (console crash #3: boot.log ended between "runtime: opening
// database" and the first VFS log). A plain function-scope bool with a constant
// initializer carries no guard, so it cannot re-enter itself.
void installPs4Vfs() {
    static bool installed = false;
    if (installed) return;
    installed = true;
    // Separate the two failure modes the console log conflated: an
    // sqlite3_initialize() error (e.g. NOMEM from its internal malloc probe)
    // versus a registration error. Each rc is logged so a failed boot names
    // the exact subsystem instead of a generic "open failed / no handle".
    const int initRc = sqlite3_initialize();
    lso::ps4::logTag("vfs: sqlite3_initialize rc", initRc);
    const int regRc = sqlite3_vfs_register(&g_vfs, 1);
    lso::ps4::logTag("vfs: register rc", regRc);
    sqlite3_vfs* dflt = sqlite3_vfs_find(nullptr);
    lso::ps4::log(std::string("vfs: default=") + (dflt && dflt->zName ? dflt->zName : "(null)"));
}

// SQLITE_OS_OTHER=1 hands OS initialization to the application; SQLite calls
// these lazily from sqlite3_initialize before the first database open. The
// lso-ps4 VFS is registered explicitly by installPs4Vfs() (Database::open
// calls it before the first open), never from inside this hook — see the
// recursion note above installPs4Vfs.
extern "C" int sqlite3_os_init(void) {
    return SQLITE_OK;
}

extern "C" int sqlite3_os_end(void) {
    return SQLITE_OK;
}

} // namespace lso::db

#else

#include "lso/vfs_ps4.hpp"

namespace lso::db {

void installPs4Vfs() {
    // Host builds use the platform default VFS.
}

} // namespace lso::db

#endif
