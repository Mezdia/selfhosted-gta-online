# Development

## Host build and tests

Windows (portable toolchain expected at `%USERPROFILE%\.lsodev`):

```sh
plugin\build-host.cmd test
```

Linux / any CMake + clang/gcc:

```sh
cmake -S plugin -B plugin/build -DLSO_BUILD_PS4=OFF -DLSO_BUILD_TESTS=ON
cmake --build plugin/build
ctest --test-dir plugin/build --output-on-failure
```

Test suites (all host-runnable):

- `lso_core_tests` — pattern, hex, config, descriptor, SFO, patch helpers.
- `lso_prim_tests` — wire-protocol parity vectors produced by
  `plugin/tools/make-parity-vectors.mjs` from the reference Node code
  (RC4 envelopes, base64/SHA vectors, stats codec, XML writer shapes).
- `lso_db_test` — schema, seeding, session/save queries.
- `lso_server_test` — real runtime + HTTP server login/ticket flow.
- `lso_endpoint_test` — stats read/write, tunables, matchmaking,
  save upload/download, static cloud files.

## Content pipeline

```sh
node plugin/tools/make-content.mjs
```

Reads committed snapshots from `plugin/content-source/` and writes
`plugin/content/` (gitignored). That output directory is what ships to
`/data/lso/content` on the console. `tools/verify-patterns.mjs` and
`tools/make-param-sfo.mjs` cover descriptor validation and packaging.

## Adding an endpoint

1. Port the handler into `source/handlers/` and declare it in
   `include/lso/rosops.hpp` (or its feature header).
2. Mount it in `source/server/router.cpp` — encrypted ROS routes go through
   `middleware::wrap` (session resolution + RC4 envelope); plain files and
   local JSON endpoints stay unwrapped.
3. Extend `tests/endpoint_test.cpp` with an end-to-end call over sockets.

## CI

`.github/workflows/ci.yml` runs the host build, the full ctest suite, and
the content pipeline on every push.
