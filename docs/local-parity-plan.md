# Local-parity rewrite plan v2 — Los Santos Online (self-hosted)

Goal: **every capability of the official LosSantosOnlinePlugin, fully local**, and
fix the current blockers. This v2 incorporates the completed reverse-engineering
of the official `LSOPlugin.prx`.

---

## 1. Reverse-engineering results (official plugin)

Confirmed from strings + xrefs + imports (raw SELF carved to a loadable ELF,
analyzed with capstone):

- Identity: `LosSantosOnlinePlugin`, built from `.../LosSantosOnlinePlugin/ORBIS_Release`.
- It is a **remote-service client**, not a local server. Domains: `prod.bluesphere.live`,
  `ps4.lossantosonline.com`. Messages: "logged in to Los Santos Online powered by
  BlueSphere", "Your account has been suspended", "No active subscription …
  renew at lossantosonline.com/settings".
- **Inline hooks with trampolines** (`"Registered trampoline for %s at %p"`); imports
  `libSceHttp / libSceNet / libSceSsl` → it hooks the HTTP/network layer.
- **Request identity via an `X-AccountId` header** (string present) → the server
  identifies the player from the header, not the ROS session ticket.
- **Runtime pattern patching** (`"FindPatternAddress: Pattern found at address"`)
  for 60fps + compatibility; the only statically-visible Sce call is
  `sceVideoOutSetFlipRate` (the 60fps mechanism).
- Presence via `np:service:presence:*`; dialogs via `libSceMsgDialog / CommonDialog`;
  self-updater; account auth via `prod.bluesphere.live/api/loginAuth`.
- **No local HTTP server and no `rockstargames.com` / host-redirect strings.**

### What this means for us
- Their online model depends on their **remote infrastructure + client-side
  hooks/identity**. Our plugin relies on the game's own ROS auth, which it never
  performs against us (cached session) → bodies undecryptable.
- The proven, transferable architecture is: **hook the HTTP layer + inject a
  local identity header + runtime pattern patching**, then make the *server* trust
  that identity. Everything can be local.

### Known RE gap (closed in P0)
The SELF's dynamic/reloc tables are outside the carved file, so we could not
resolve the exact hooked function addresses or the pattern byte arrays. The RE
needed for *our* implementation is of the **game** (how GTA builds/sends ROS
requests via libSceHttp), which we will do from a live module dump.

---

## 2. Current measured state of our plugin

- Boot → DB → seed → server → patching all work; game reaches `127.0.0.1:20862`.
- ROS bodies cannot be decrypted without the session key; **no `CreateTicketNp3`**
  reaches us (banned and clean accounts reuse a cached session) → form reads 400.
- Clean account stalled with "could not download files from rockstargames.com";
  no GET reached us → TLS-to-plain or unpatched host (build `p` logs TLS SNI).

---

## 3. Target architecture (all local)

1. **Server core** (keep + harden): embedded HTTP + SQLite, ROS endpoints, content,
   fail-closed boot, diagnostics.
2. **NEW — client integration layer in the PRX:**
   - **Inline-hook/trampoline engine** (detour + stolen bytes, thread-safe,
     fail-closed verification).
   - **HTTP interception** on libSceHttp: inject a local identity header
     (`X-Lso-User` / `X-Lso-Token`), ensure loopback destination + plain http, and
     (as RE shows necessary) handle the request/response envelope so bodies are
     usable. The server authenticates from the injected header → independent of the
     game's ROS session handshake.
   - **Runtime pattern engine** (replaces stale descriptors): scan the live eboot,
     `mprotect`, patch. Covers host rewrite, compatibility, and the 60fps path
     (`sceVideoOutSetFlipRate` + frame-rate patches).
3. **Local identity & presence:** local profile (no subscription), presence backed
   by the local DB, status dialogs/toasts (SceMsgDialog / GoldHEN toast).
4. **Diagnostics:** TLS-SNI log, request log, hook-landing log, module-dump mode,
   fail-closed on every hook/patch failure.

**Auth strategy:** adopt the **empirically proven model** (HTTP hook + identity
header) as primary; keep **force re-auth** as a fallback if header-based identity
proves insufficient for encrypted endpoints.

---

## 4. Phases (each gated by a measurement)

- **P0 — Ground truth & RE of the game.** Reproduce "could not download files" on
  a clean account (build `p` TLS-SNI log). Add a live-module dump mode; locate how
  GTA sends ROS requests (libSceHttp call sites), the ROS host/path construction,
  and the frame-rate path. Output: exact hook points + download failure cause.
- **P1 — Hook engine.** Implement detour+trampoline; POC-hook one libSceHttp import
  and prove it lands without crashing; log landing + fail-closed.
- **P2 — Local identity via HTTP interception.** Inject `X-Lso-User`; server
  authenticates from it; verify real form/data flow and decrypted stats/saves.
  (Fallback: force re-auth → server-issued session.)
- **P3 — Pattern engine.** Implement scan+patch; author 1.57/latest patterns for
  host rewrite, compat, and 60fps (with `sceVideoOutSetFlipRate`); validate live.
- **P4 — Parity features.** Local presence, dialogs/toasts, identity, content.
- **P5 — Packaging.** Optional *local* installer (PRX + `plugins.ini`), no remote.
- **P6 — Hardening.** Tests, docs, fail-closed guarantees, regression suite.

### Acceptance criteria
- Game reaches our server and **real (non-garbage) form fields** arrive.
- Stats read/write and save upload/download work end-to-end with a clean account.
- No "could not download files"; the failing URL is served locally.
- 60fps + compatibility patches apply on 1.57/latest via live patterns.
- No crash on any path; every failure fails closed and logs.

---

## 5. Risks
- PS4 inline hooking is delicate (trampoline correctness, threads, TOC). Mitigate
  with P1 POC + fail-closed.
- The exact hook/crypto handling requires the P0 game RE; schedule it first.
- "All capabilities" cannot include the remote subscription/account/updater; they
  become a no-auth local profile by design.
