# PS4 plugin development

The plugin embeds the whole private-server backend (HTTP server + SQLite +
ROS endpoints) inside the GTA V process. The portable core, the wire-protocol
code, and the endpoint ports are host-tested; the ORBIS glue compiles against
the OpenOrbis toolchain and is console-tested only when hardware is
available.

## Boot flow (`source/ps4/module.cpp`)

```text
1. read /data/lso/lso.ini (optional; defaults apply)
2. read /app0/sce_sys/param.sfo -> APP_VER
3. load + validate the version descriptor (fail-closed)
4. boot runtime: SQLite migrate/seed, content, local identity
5. start loopback HTTP server (listenPort -> fallbackListenPort)
6. in-process enroll + login -> one-time auth code
7. patch eboot: hostnames (longest-first), https->http scheme, byte patches
```

Order matters: the server must listen before the game's host strings are
rewritten, or the first ROS call would hit a dead endpoint.

## Runtime storage layout

```text
/data/lso/lso.ini                    optional configuration
/data/lso/lso.log                    plugin log (append mode)
/data/lso/versions/*.json            patch descriptors
/data/lso/content/                   from plugin/tools/make-content.mjs
/data/lso/content/stats/stat_lookup.jsonl
/data/lso/content/ugc/mission_metadata.jsonl
/data/lso/content/static/...         tunables, manifests, news, commerce
/data/lso/store/lso.db               embedded SQLite database
/data/lso/store/saves/...            versioned save blobs
/data/lso/store/stats/...            per-user stats blobs
/data/lso/store/ugc/...              mission payload files
```

`lso.ini` (defaults):

```ini
[Server]
listenPort = 80
fallbackListenPort = 20862

[Runtime]
root = /data/lso

[Version]
descriptorDir = /data/lso/versions

[Patch]
enable60Fps = false
enableCompat = true
allowUnverified = false
```

## Descriptor workflow

1. Obtain a decrypted module dump of the target build.
2. Validate patterns:
   ```sh
   node plugin/tools/verify-patterns.mjs --descriptor plugin/versions/1.57.json --binary dump.bin
   ```
3. Set `status` to `validated` only after a clean report and on-console
   testing; `allowUnverified=true` bypasses the gate for experiments.
4. `schemeStrings` rewrites URL schemes after host strings land — the
   default descriptor maps `https://` to `http://` so the loopback server
   can stay plain HTTP.

## PS4 build

```sh
cmake -S plugin -B plugin/build-ps4 -DLSO_BUILD_PS4=ON -DLSO_BUILD_TESTS=OFF ^
  -DCMAKE_TOOLCHAIN_FILE=plugin/cmake/ps4-toolchain.cmake
cmake --build plugin/build-ps4
```

`create-fself` packages `LSOPlugin.elf` into `LSOPlugin.prx`:

```sh
create-fself -in LSOPlugin.elf --out LSOPlugin.oelf --lib LSOPlugin.prx --paid 0x3800000000000011
```

## PS4 SQLite VFS

`source/db/vfs_ps4.cpp` registers a custom VFS for `SQLITE_OS_OTHER`: sceKernel
file APIs with a process-global mutex replacing fcntl locks (the console
filesystem has no byte-range locking). Host builds keep the platform default
VFS.

## Boundaries

Private use only; legally obtained game files; no Rockstar assets or keys
committed. Console modding and online-service use may violate platform and
game terms.
