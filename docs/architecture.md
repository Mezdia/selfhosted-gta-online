# Architecture

## Purpose

One GoldHEN SPRX turns a jailbroken PS4 running GTA V into its own private
GTA Online server. Everything the game expects from Rockstar's ROS/Cloud
services is served from inside the game process: an HTTP server, an embedded
SQLite database, and a local storage layout under `/data/lso`.

## High-level flow

```text
module_start
  1. config (/data/lso/lso.ini) + param.sfo APP_VER + version descriptor
  2. embedded runtime boot
        SQLite open/migrate/seed  (/data/lso/store/lso.db)
        content snapshot seeding  (/data/lso/content/...)
        local console identity + user provisioning
  3. loopback HTTP server  127.0.0.1:80  (fallback 127.0.0.1:20862)
  4. in-process local auth: enroll -> credential, login -> one-time auth code
  5. eboot patches
        Rockstar hostnames  -> 127.0.0.1[:port]     (longest-first ordering)
        https://            -> http://              (plain HTTP, no TLS)
        descriptor byte patches                     (fail-closed)
  6. game performs CreateTicketNp3 against the local server and plays
```

The game's own simulation (free roam, missions, heists) runs client-side;
the embedded server provides auth, tickets, cloud saves, profile statistics,
tunables, UGC metadata, matchmaking, presence, and social data.

## Components

| Area | Files | Responsibility |
| --- | --- | --- |
| Primitives | `source/core/*` | RC4 wire codec, base64/SHA, XML/JSON writers, stats codec, form parsing, pattern/patch/descriptor/config |
| Storage | `source/db/*` | SQLite schema + seeder, runtime paths, PS4 VFS |
| Server | `source/server/*` | HTTP listener, ROS encrypt/decrypt middleware, route table, runtime (sessions, local auth) |
| Handlers | `source/handlers/*` | auth (CreateTicketNp3/Np4), profilestats, saves, tunables/static files, matchmaking, presence, UGC, social, misc, P2P cert |
| ORBIS glue | `source/ps4/*` | module_start flow, eboot patching, logging, auth client |
| Third party | `third_party/*` | SQLite amalgamation, miniz tinfl, micro-ecc |
| Content | `content-source/`, `tools/make-content.mjs` | seed snapshots + static assets -> `/data/lso/content` |

## Wire protocol

Byte-exact port of the reference Node.js implementation:

- **Requests** (game -> server): 16-byte key preamble (master-key XOR
  derived from the platform key + optional session key), continuous RC4
  stream over the payload, SHA-1 trailer per 1024-byte block.
- **Responses** (server -> game): same envelope plus a leading 4-byte
  block-size field; the decrypt walk skips the inter-block trailers.
- **User agent**: `ros <base64>` payload with a 4-byte XOR prefix encoding
  platform, version, session, and account ids.
- **Bodies**: urlencoded / JSON / multipart, parsed after decryption; the
  WriteStats `data` field is binary (raw-deflate packed stats).

## Data model (SQLite)

Single file `/data/lso/store/lso.db`. Main groups: identity/auth (`users`,
`console_identities`, `auth_codes`, `auth_credentials`, `auth_tickets`),
builds (`game_builds`, `tunable_snapshots`), gameplay (`game_sessions`,
`active_players`, `save_blobs`), content (`stat_lookup`, `ugc`, `ugc_files`,
`news`), social (`friendships`, `inbox_messages`, `achievements`,
`player_achievements`, `presence_subscriptions`, `progression_presets`).
Blobs (saves, stats, UGC files) live as files under `/data/lso/store/`
instead of object storage.

## Authentication

1. First boot provisions a console identity, a local user, and a credential
   (the runtime is single-console; enrollment is automatic and in-process).
2. `login` mints a one-time auth code bound to the console id.
3. The game's `CreateTicketNp3` consumes the code and receives the ROS
   ticket XML (services, privileges, RockstarAccount, session material).
4. Subsequent calls resolve the session via `ros-sessionticket`; the
   AuthTicket row enforces expiry/revocation.
