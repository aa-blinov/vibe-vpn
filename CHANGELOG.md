# Changelog

All notable changes to vibe-vpn. Versions are ordered newest first.

<!--
  The format is Keep a Changelog. Each entry says what changed and why it
  was worth changing.

  The traps do not go here. They go in AGENTS.md, because the changelog is
  read by the people who use the software and the traps are read by whoever
  works on the code next.
-->

## [Unreleased]

### Added

- Android app v0.3.4: UI/UX cleanup for a simple app feel — new portal-mark
  adaptive launcher icon (night radial background, sage/cream layered arch and
  ember core; monochrome notification icon), portal mark only in the status
  card (no duplicated header icon); vector icons (power, QR, file, edit,
  arrows, ping, log) replace text bullets;
  friendly state wording («Защищено» / «Не подключено»); one primary
  Connect/Disconnect button; collapsible manual YAML editor and session log
  (hidden by default); friendly validation errors without raw Go exceptions.
  Multiple servers: profiles are stored in SharedPreferences, scanning a QR
  adds or selects a profile (derived from the server address, deduplicated),
  «Профили» opens a chooser with delete-current, switching disconnects-proof
  (blocked while VPN is active), and the active profile is mirrored to
  `files/client.yaml`. Fresh installs start with no fake template profile.
  Verified in the Docker emulator: main tunnel test, single-profile QR decode,
  and a two-QR profile switch test (two profiles persisted, active index
  switches, re-scanning the first selects it without duplicating). Also
  operator-confirmed on a physical Honor Magic 8 Pro (Android 16): v0.3.4
  installs over v0.3.2, QR profile import works, and the VPN connects.
- Android app v0.3.3: handle Android 15/16 edge-to-edge system bar insets
  in MainActivity and ScanActivity (content no longer overlaps the status or
  navigation bars); request camera permission on the main screen before
  opening the scanner, with in-app permission panel and settings fallback in
  ScanActivity; size the camera preview SurfaceView to the preview aspect ratio
  (no stretched/rotated preview); validate the profile with the Go bridge
  before connect and before applying QR/file imports, map YAML errors to a
  clear Russian hint (a numeric/non-config QR no longer produces a raw Go
  exception in the connection card), and make the scanner ignore QR codes whose
  text does not look like a vibe-vpn config. The sample Android config was
  shortened to the required keys (246 bytes) and its QR regenerated at 1024 px
  for easier scanning (same client key and server parameters).
- Android APK v0.3.2 now targets 16 KB page-size devices (Android 15/16
  flagships such as Honor Magic 8 Pro): `gomobile bind` links the arm64 and
  x86_64 Go libraries with `-Wl,-z,max-page-size=16384`/`common-page-size=16384`
  (ELF LOAD align `0x4000`), native libs are stored uncompressed with
  `extractNativeLibs=false`, and the APK is aligned with `zipalign -P 16 4`.
  Without this, 16 KB-page devices reject the APK with a generic “app not
  installed” error. Verified in the Docker emulator (handshake, ping, graceful
  stop still pass with uncompressed 16 KB-aligned libs).
- Android UI v0.3.1: the app uses the speech-diary night/paper/ember/sage
  palette (hero connection card with traffic/ping tiles, profile and log
  cards); «Сканировать QR» opens a camera QR scanner and «Файл / QR» imports a
  YAML file or decodes a QR PNG/JPEG via ZXing Core 3.5.3
  (`clients/android/app/libs/core-3.5.3.jar`, Apache-2.0, the only Java
  dependency; APK still built with javac+d8). Emulator test verifies QR image
  decode matches the YAML profile exactly.
- Experimental Android client (`clients/android`): a gomobile-bind library
  (`clients/android/mobile`) wraps the existing Go session and the shared
  dialer (extracted to `internal/clientdial`), adapts the `VpnService` TUN fd
  via `tun.OpenFD`, and requires `client_ip` because Android must add routes
  before `establish()`. The client sends `client_ip` as a 4-byte preferred
  IPv4 hint in the encrypted handshake3 payload; the server honors it when the
  address is free and inside its subnet and falls back to the pool otherwise
  (older clients/servers ignore the optional payload). The Java app has a YAML
  editor, connect/disconnect,
  live status/logs and a foreground notification; it excludes itself from the
  VPN so the Go dialer does not loop. `clients/android/run-docker-test.sh`
  builds the debug APK with `gomobile bind`, `aapt2`, `d8` and `apksigner`,
  boots a headless x86_64 Android 11 emulator with KVM in Docker and verifies
  a real handshake, server session, `ping 10.77.0.1` through the VpnService and
  graceful stop against an in-container server. `config.Parse` is exported for
  the bridge, CI now formats/tests `clients/android/mobile`, and `go.mod`
  records `golang.org/x/mobile` as a tool-only dependency.
- Game and stealth presets: `setup server|client -mode game` and one-command
  `server`/`client -mode game` generate a low-latency profile (`transport: udp`
  on the client, zero padding, jitter, decoys and pacing on both sides), while
  the default `-mode stealth` keeps the anti-fingerprinting shaping (`web` +
  jitter + decoys on the client, `bucket` + decoys on the server). The dashboard
  profile editor exposes the same two presets as one-click buttons in the
  shaping section; unknown modes are rejected.
- Windows DPI desync via winws/winws2 and the WinDivert driver. The
  desync integration was Linux-only (nftables queue) before; on Windows
  the client now steers its own TCP flow through zapret the same way.
- Zapret2 desync strategies on both platforms: set `desync.strategy` to
  a `--lua-desync` profile (presets such as `multisplit:pos=1` with
  optional seqovl blob patterns) and `desync.lua_dir` to the directory
  holding `zapret-lib.lua`/`zapret-antidpi.lua`. Legacy zapret1 fields
  keep working and are overridden when a strategy is set.
- `vibe-vpn desync test`: tries the configured strategy, built-in
  zapret2 presets, and the legacy fields against the configured server
  endpoint (one real TLS probe per strategy) and reports which profiles
  let the ClientHello through from the current network.
- `vibe-vpn service install|uninstall|status` on Windows: runs the
  client as an auto-start LocalSystem service with restart-on-failure,
  instead of a permanently open elevated console. The client registers
  a real SCM service handler, so `sc stop` shuts it down gracefully
  instead of hanging in STOP_PENDING until SCM force-kills it.
- `vibe-vpn ssh`: ensures the tunnel from `-config` is up (starting the
  client daemon when needed, waiting for its handshake), then execs
  the system OpenSSH client with the given destination and arguments.
- Native desktop clients: WPF for Windows (`clients/windows`) and GTK4
  for Linux (`clients/linux`), both driving the same CLI verbs and ctl
  socket. CI builds the GTK client and smoke-runs it under Xvfb.
- Client liveness: a connected client that receives no authenticated frame
  for three keepalive intervals (minimum 500 ms, capped by `session_timeout`)
  treats the path as dead, attempts transport migration and falls back to a
  full reconnect; the migration wait is capped at 3 s. This prevents a server
  restart or blackholed carrier from leaving the tunnel default route silent
  for `session_timeout` (300 s). Covered by `TestDeadPeerTriggersFastReconnect`.
- Server dashboard clients table: the server daemon answers the ctl
  `sessions` command with JSON from `Manager.Sessions()` (authenticated live
  sessions only: sid, IPv4/IPv6 tunnel addresses, client public key and
  fingerprint, remote socket address, connected/last-seen timestamps, traffic,
  packet, drop, rekey, migration and batch counters). The dashboard exposes
  `/api/sessions` and renders a live «Клиенты сервера» table on server
  profiles; client profiles hide it. Remote server administration remains an
  SSH port-forward to the loopback-only dashboard; docs show the exact
  commands.
- Dashboard history: client and server daemons record a 5 s status snapshot
  to `<config>.history.jsonl` (0600, 24 h retention, hourly atomic
  compaction), including while the dashboard is closed. The dashboard exposes
  `GET /api/history?minutes=` and 15 min / 1 h / 6 h / 24 h range chips on the
  throughput chart; the controller also appends a fallback sample for older
  daemon binaries. Reloads/restarts keep the history (counter resets are
  treated as zero-rate restarts, never negative spikes). Covered by
  `internal/history`, `/api/history` handler and controller tests.
- Local web dashboard (`vibe-vpn dashboard -config ... [-listen
  127.0.0.1:8787]`): embedded single-page UI with live throughput chart,
  RTT/counters cards, connection details, log tail, client Connect/Disconnect
  and a schema-driven validated profile editor for client and server configs.
  The API requires a per-process token embedded in the page; private keys are
  never sent to the browser and stay untouched on save.
- Lossless rekey: overlapping key epochs (client active/pending/previous,
  server active/previous), `rekey-ack` sealed with the new epoch, 500 ms
  retransmission of unanswered steps, 15 s previous-epoch receive grace,
  ±20 % jitter on the time-based trigger, and reconnect if confirmation
  is missing for 10 s. Data, keepalives and decoys continue during rekey.
- Negotiated `data-batch` frames: when both peers advertise `CapBatching`
  via `MsgCapabilities`, queued packets up to the tunnel MTU are packed
  into one AEAD frame (saving nonce/tag/header per extra packet). Older
  peers ignore unknown types and never receive a batch.
- Optional token-bucket pacing (`shaping.pacing_mbps`, default off) for
  outbound data frames.
- ICMP PTB synthesis: oversized tunnel packets generate Fragmentation
  Needed (IPv4) or Packet Too Big (IPv6) replies quoting the offending
  packet and carrying the tunnel MTU, instead of being silently dropped.
- Pending-handshake pool: unauthenticated sessions are capped by
  `max_pending_handshakes` (default 2048, 64 per source IP), never consume
  `max_sessions` slots or addresses, and are promoted only after Noise
  authentication in `handshake3`.
- Stateless UDP cookie gate: the first datagram from an unknown address is
  classified before an endpoint or pending session exists. Cookie-less or
  invalid-cookie handshake1 gets a 48-byte challenge and allocates nothing;
  malformed datagrams are dropped without state; only a valid cookie (bound
  to source IP and hour window) or an authenticated migration frame enters
  the pending pool.
- Transport failover rotation: if a carrier connects but its session
  handshake fails, the next reconnect tries the following carrier; a
  completed handshake restores the primary order.
- Happy Eyeballs transport race: carriers are dialed in a staggered race
  (250 ms delay, immediate on dial error), the first successful transport
  wins and losing successful dials are closed.
- Authenticated transport migration (`MsgMigrate`/`MsgMigrateAck`,
  `CapMigration`): when the current carrier fails, the client moves the live
  Noise session to a new UDP/TLS/raw carrier without a new handshake. Keys,
  sequence counters, replay windows, assigned addresses and rekey state are
  preserved; the server verifies the migration frame through the normal
  replay window and rejects replays; failed migration falls back to a full
  reconnect.
- Windows route teardown: `routing.RemoveClientRouting` deletes the tunnel
  default route and stops the Windows 20-second route-maintenance ticker
  before the Wintun adapter closes. A clean client/service stop restores the
  physical default route immediately instead of waiting for adapter removal;
  the Linux implementation is a no-op (interface deletion drops the routes).
  Verified live by stopping the Windows SCM service and checking adapter,
  routes, DNS and direct HTTPS while stopped.
- Lossy-network perf gate and Windows Wintun stress test: `make perf-netem`
  runs `TestPerfNetem` in a netns with `tc netem delay 15ms 3ms loss 1%` on
  both veth ends and gates ICMP loss/RTT and TCP throughput through the real
  tunnel; CI runs it after integration. `tests/wintun-stress.ps1` drives a
  live Windows Wintun tunnel (100 pings, sequential HTTPS down/up and a
  4-flow concurrent burst) with thresholds; measured 0% loss, 81.2 ms avg RTT,
  2.48 MB/s down, 0.82 MB/s up, 4/4 concurrent flows. Server logs a startup
  warning when `peers` is empty, and the pairing-first empty-allowlist default
  is documented as a deliberate prototype choice (use `enroll`/`peers` for
  production).
- Performance gates and stateless-cookie stress tests: `make perf` runs AEAD
  latency (gate 60 µs/op), full client/server loopback UDP pipeline throughput
  (gate 5k pkt/s) and a 20,000-datagram cookie-less first-datagram flood from
  8 source IPs that must reject all, allocate zero pending/active/endpoint
  state and sustain ≥5k/s. A real-socket stress test drives 1,000 rejected
  first datagrams through the UDP read loop and verifies the endpoint map
  stays empty. Wired into CI as `perf gates + stress`.
- New observability: `prev_key_open`, `batches_tx/rx`, `ptb`, `migrations`
  counters in status lines and Prometheus metrics, plus `pending=` /
  `vibe_pending_handshakes`.

### Fixed

- Windows client received no tunnel traffic at all: `WintunReceivePacket`
  does not block on an empty ring, it returns `ERROR_NO_MORE_ITEMS`, and
  the TUN reader treated that as fatal and exited silently at startup.
  `ReadPacket` now waits on the driver's read event and retries. Found
  in the first live Windows deployment, where the adapter counters grew
  while the session read nothing.
- Windows default route through the tunnel was installed with
  `route add` and no interface, so Windows bound it to the physical NIC
  and the tunnel route lost on metric; internet traffic bypassed the
  tunnel entirely. The default route is now added with netsh bound to
  the tunnel interface by name, like the IPv6 route already was.
- The client session now logs when its TUN read loop exits, instead of
  leaving a silently dead data plane.
- UDP transport sockets now request 4 MiB send/receive buffers.
  Kernel defaults hold only ~150 tunnel datagrams, so bulk bursts that
  outrun the session goroutines were dropped silently by the kernel.
- Windows tunnel default route died ~90 seconds after being added:
  Windows marks next-hop routes via Wintun interfaces Dead because its
  neighbor-reachability probes for the gateway (ARP) are dropped by the
  L3 miniport and can never be answered, after which traffic silently
  falls back to the physical default route. The route is now installed
  with `route add ... IF <index>` and refreshed by a maintenance loop
  every 20 seconds. (The on-link variant without a next hop is worse:
  the route reads Alive while per-destination neighbor resolution
  blackholes TCP, so do not switch to it.)
- Windows IPv6 setup never took effect: the netsh ipv6 calls used
  `name=`/`next_hop=` parameter names netsh rejects with its usage
  text, so the ULA address and default route were never configured.
  They now use `interface=`/`nexthop=`.
- Windows client crashed with an access violation (0xc0000005 in
  wintun.dll) on every graceful shutdown: `Close` called
  `Session.End`/`Adapter.Close` while the TUN reader goroutine was
  still inside `WintunReceivePacket`/the read-event wait. Under the
  service this became exit code 1067 with SCM's "terminated
  unexpectedly", so `sc stop` was immediately followed by the
  restart-on-failure action and the service could not be stopped.
  `wintunDevice` now tracks in-flight reads with a WaitGroup and Close
  waits for them before ending the session; the read-event wait is
  sliced (50 ms) and runs outside the session mutex (holding the mutex
  during the wait serialized WritePacket behind every timeout and
  collapsed throughput). `sc stop` now ends with exit code 0 and no
  restart.
- Server NAT also installs FORWARD accept rules for the tunnel
  interface (IPv4 and IPv6): on hosts whose FORWARD policy is DROP
  (any Docker host) the masquerade rule alone dropped tunnel client
  TCP while ICMP still passed. The same setup now accepts UDP/53 from
  the tunnel interface on INPUT so the gateway dnsproxy is reachable
  on hosts with a default-deny INPUT (UFW): without it, tunnel DNS
  queries arrived on vpn0 and were dropped before reaching dnsproxy,
  making every new domain stall in clients. Rule deletion now passes
  the chain name, so restarts replace rules instead of duplicating them.
- Windows client endpoint pinning never worked when `server` was a
  hostname: the raw name was passed to `route add`, which does not
  resolve DNS names, so the host route was silently not installed and
  new connections to the server (SSH, monitoring) followed the tunnel
  default route into the tunnel itself. The server host is now
  resolved and every IPv4 address is pinned to the physical default
  interface (explicit gateway, interface index and metric 1).
- Windows IPv6 interface MTU stayed at 65535: only the IPv4
  subinterface MTU was configured. Dual-stack sites prefer IPv6, whose
  oversized packets the client then dropped at the session MTU check,
  leaving browsers hanging. Both address families are now set to the
  tunnel MTU, and the generated server/client MTU default of 1280
  keeps outer UDP packets (~1347 bytes) below common ~1400-byte path
  MTUs; at 1400 the outer packet was ~1467 bytes, above the measured
  path MTU, causing TLS handshakes and downloads to stall.

## 0.1.0 — 2026

### Added

- The first release. What it does, in one paragraph, and what a user can
  do with it that they could not do before.
