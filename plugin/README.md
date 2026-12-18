# PS4 client plugin (self-contained runtime)

**Created by Mortysmithir.**

ORBIS SPRX that embeds the whole private-server backend: HTTP server +
SQLite + ROS endpoint ports, all inside the GTA V process on a jailbroken
PS4 (GoldHEN). See the repository README for architecture and install
layout, and `AGENTS.md` at the repo root for the full engineering guide.

## Host verification

```sh
cmake -S . -B build -DLSO_BUILD_PS4=OFF -DLSO_BUILD_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

Test binaries:

- `lso_core_tests` — pattern/hex/config/descriptor/SFO/patch primitives.
- `lso_prim_tests` — wire-protocol parity vectors (RC4, base64, SHA, stats
  codec, XML writer, user-agent, multipart) generated from the reference
  implementation with `tools/make-parity-vectors.mjs`.
- `lso_db_test` — schema creation, snapshot seeding, session/save queries.
- `lso_server_test` — boots the real runtime + HTTP server and drives the
  login/ticket flow over sockets with the encrypted middleware in the loop.
- `lso_endpoint_test` — full ROS surface: stats read/write, tunables,
  matchmaking advertise/find, save upload/download round trip, static
  cloud files.

## Content pipeline

```sh
node tools/make-content.mjs
```

Decodes `content-source/*.b64` seed snapshots and copies static ROS assets
into `content/` (gitignored). Ship `content/` to `/data/lso/content` next
to the plugin.

## Descriptor validation

```sh
node tools/verify-patterns.mjs --descriptor versions/1.57.json --binary /path/to/decrypted-module.bin
```

Every required pattern must match exactly once; only then set
`status` to `validated`.

## PS4 build

```sh
cmake -S . -B build-ps4 -DLSO_BUILD_PS4=ON -DLSO_BUILD_TESTS=OFF ^
  -DCMAKE_TOOLCHAIN_FILE=cmake/ps4-toolchain.cmake
cmake --build build-ps4
```

Link flags mirror the official OpenOrbis SPRX template; `create-fself`
produces `LSOPlugin.prx` when present.

## Boundaries

Private use only; legally obtained game files; no Rockstar assets or keys
committed. Console modding and online-service use may violate platform and
game terms.
