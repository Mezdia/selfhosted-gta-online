# Remaining work and current blockers

## Completed in the current tree

- Self-contained plugin architecture: embedded HTTP server, SQLite storage,
  PS4 VFS, and ROS endpoint ports all inside the SPRX.
- Wire-protocol parity with the reference implementation, pinned by vectors
  (`tools/make-parity-vectors.mjs` -> `tests/prim_tests.cpp`).
- End-to-end host tests: login/ticket flow, stats read/write (deflate+packed
  payloads), tunables, matchmaking advertise/find, save upload/download,
  static cloud files, health, local auth.
- Descriptor machinery: longest-first host strings, `schemeStrings`
  https->http rewrites, fail-closed validation, per-build `lso.ini`.
- Content pipeline from committed snapshots (`plugin/content-source`).

## 1. PS4 1.57 (and latest) descriptor validation

**Status:** descriptors are `needs-validation`; the plugin fails closed for
byte patches. The connect path no longer depends on them: host/scheme string
patching (shrink-aware, so URLs keep their paths), the wildcard
`*.rockstargames.com` pass (standalone **and** URL-embedded), and the
runtime hooks below redirect ROS traffic without any validated byte pattern.
What still needs a dump:

- The `is_safe_to_progress` byte patch. Its 1.52–1.56 prologue patterns are
  stale for 1.57 and `patches[]` is empty, so if a given build gates the
  online flow *before* the first ROS call (e.g. a "safe to progress" check
  that refuses to continue while offline), only this patch can remove that
  gate — no hook point for it is known yet.
- `certPattern` stays null: plain-HTTP redirection makes TLS verification
  irrelevant for patched URLs, but a build that negotiates HTTPS through a
  path the hooks cannot see would still hand-shake against the plain
  loopback server (the server logs the TLS ClientHello SNI in that case).

Needed, unchanged:

- A decrypted module dump (or matching `eboot.bin`) for GTA V PS4 1.57 and
  the latest build you intend to support.
- An OpenOrbis-compatible toolchain (`OO_PS4_TOOLCHAIN`) and a jailbroken PS4.
- Validate with `plugin/tools/verify-patterns.mjs`; on-console pass, then set
  `status: "validated"`.

## 2. Auth-code injection hook

**Status:** `installAuthInjectionHook` stays a stub (RE blocked), but it is
no longer load-bearing. `CreateTicketNp3`/`Np4` keep the strict path for a
non-empty minted code (stale codes still 404), and **auto-issue** a ticket
for the provisioned local user when the game presents its `issuerId` with an
*empty* auth code — which is always the case until the injection hook fills
the game's buffer. This is safe under the project's loopback-only invariant:
the only client that can reach the handler is this console's own game.
Recovering the hook point remains desirable (it would restore the strict
path end-to-end and remove the empty-code special case), but nothing blocks
local sign-in on it anymore.

## 2b. Network redirection coverage (hooks)

With the string patches, traffic is redirected at every layer the game can
use, in order:

1. **Binary literals** — descriptor host strings + scheme strings, rewritten
   with string compaction (`replaceStringShrink`) so embedded URL paths
   survive; plus the wildcard pass over every remaining
   `*.rockstargames.com` (standalone entries and URL-embedded hosts,
   explicit `:port` consumed).
2. **`sceNetResolverStartNtoa`** — any `*.rockstargames.com` lookup answers
   `127.0.0.1` without touching DNS.
3. **`sceHttpCreateConnectionWithURL` / `sceHttpCreateRequestWithURL`** —
   runtime-built URLs get scheme+host rewritten to the loopback bound port.
4. **`sceHttpCreateConnection`** — host/scheme/port form pinned to
   (`127.0.0.1`, `"http"`, bound port). (Its signature takes the scheme as a
   string; an earlier declaration truncated it.)
5. **`sceNetConnect` and libc `connect`** — last-resort destination rewrite
   on a stack copy: any IPv4 destination on port 80/443 becomes
   `127.0.0.1:<bound port>`. This catches hard-coded IPs and hosts the
   multi-record resolver (`sceNetResolverStartNtoaMultipleRecords`, log-only
   because the SDK headers do not describe its records buffer) let through.

Hooks arm eagerly from a boot poller thread (the networking modules load
lazily, after plugin boot) instead of after the first connection, and the
server dispatches one thread per connection on ORBIS.

**Not covered / unverified:** PSN sign-in gating screens (if a build refuses
to start the ROS flow before an NP status check passes, that check needs its
own hook or byte patch — no symbol is known), ROS endpoints on non-80/443
ports (none known; the cert store pattern would be the entry point), and UDP
P2P (out of scope, single console).

## 3. Console-test items for notifications

**Status:** implemented, awaiting first console test. `source/server/notify.cpp`
sends SceSysUtil toasts (the standard top-right corner notification, the same
channel GoldHEN uses):

- startup toast reports the full health state (server port, DB, auth,
  content, patch counts) or the exact failing boot step;
- an online toast fires once when the game completes its first
  `CreateTicketNp3` (entering local online) and re-arms on SignOut.

Verify on first console run: the `SceSysUtilSendNotificationRequest` layout
(0x460, char[1024] UTF-8 message), the `SCE_SYSMODULE_SYSUTIL` id
(`#define` fallback 0x0021 in notify.cpp), toast `type=1`, and that
`SceSysUtil` loads from inside the game process under GoldHEN. If the toast
does not appear, try `type=0` and a UTF-16 message field first.

## 4. P2P certificate issuer

**Status:** `CreateP2PCertificate` returns 503. Issuing the P2P client
certificate needs a minimal X.509/DER encoder + ECDSA-P256 signing on top of
the bundled micro-ecc (the reference shelled out to the OpenSSL CLI, which
does not exist on console). Bundled but unused: `third_party/uECC`.

## 5. Relay / multi-console play

**Status:** out of scope by design (single console, loopback bind). LAN play
would require re-enabling the UDP relay from the reference implementation and
a non-loopback bind.

## 6. Unverified wire shapes (carried over)

Friends/Inbox/achievements XML and the exact relay handshake were never
captured from the real game; handlers return plausible envelopes matching the
reference implementation. Capture-based correction applies here as before.

## 7. Official mission payloads

Mission metadata seeds (1125 rstar/verif rows) ship, but the binary `.ugc`
payload files must come from legally obtained game content and be placed
under `/data/lso/store/ugc/<missionHash>/`.
