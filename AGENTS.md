# AGENTS.md — agent context for `vibe-vpn`

A Go VPN prototype whose point is that the transport layer can be replaced
without touching the session layer. One binary holds the server, the client
and the setup tools; the server runs on Linux, the client on Linux and
Windows. This file is what you need to work on the project without reading
all of it.

## Run / build / test

```bash
make build         # build ./bin/vibe-vpn
make test          # go test -count=1 ./internal/... ./cmd/... ./clients/android/mobile/
make cover         # the same suite with per-package coverage
make vet           # go vet ./...
make fmt           # gofmt over every package
make integration   # real TUN devices inside a network namespace (root)
make soak          # a 30-second ping flood against a live tunnel (root)
make install       # binary, systemd units and example configs under PREFIX
make build-windows # dist/vibe-vpn.exe, a Windows binary built on Linux
```

Go 1.26 is the floor in `go.mod` (`go 1.26.0`); CI and the Docker images use 1.26.12.
`make integration` and `make soak` need root, `iproute2`, `nftables` and
`/dev/net/tun`. The Android client builds and runs an emulator test inside
Docker: `bash clients/android/run-docker-test.sh` (see
`clients/android/README.md`; needs `/dev/kvm`, `/dev/net/tun` and a privileged
container). The fuzz targets CI runs are `FuzzSealOpen` in
`internal/framing`, `FuzzReplayWindow` in `internal/protocol` and
`FuzzParse` in `internal/ippkt`.

## Where things live

| Path | What it is |
| --- | --- |
| `cmd/vpn/main.go` | The verb dispatch. The verb list is here, and nowhere else. |
| `cmd/vpn/client.go`, `cmd/vpn/server.go` | The two roles: config validation, TUN, transports, control socket, metrics. |
| `cmd/vpn/setup.go` | Generates a working config directory for either role. Also the source of the defaults a fresh install gets. |
| `cmd/vpn/quick.go` | The `wg-quick`-style daemon lifecycle, built on the control socket. |
| `cmd/vpn/dashboard.go` | `vibe-vpn dashboard`: webui controller, status normalization, config view/edit, Connect/Disconnect. |
| `internal/crypto/` | The Noise XK wrapper, key encoding, passphrase-encrypted keys, the handshake cookie. |
| `internal/session/` | The client session loop, the server session manager, the address pool, the counters. |
| `internal/framing/` | The wire format, the padding policies, the jitter decorator. |
| `internal/protocol/` | Message types and the replay window. |
| `internal/transport/` | The `Transport` interface, plus `udp`, `tlsx`, `rawtcp` and the shared `framed` length-prefix helper. |
| `internal/clientdial/` | Transport selector, TLS/raw/UDP dialers and Happy Eyeballs rotation shared by the CLI and `clients/android/mobile`. |
| `internal/tun/` | The Linux TUN device, the Windows Wintun adapter and the Android fd adapter behind one `Device` interface. |
| `internal/routing/` | `ip`, `sysctl` and `nft` calls for addresses, routes, forwarding and NAT. |
| `internal/desync/` | Zapret DPI desync: nfqws/nfqws2 + nftables on Linux, winws/winws2 + WinDivert on Windows. |
| `internal/ippkt/`, `internal/pcap/`, `internal/metrics/`, `internal/ctl/`, `internal/webui/` | IPv4 header parsing, pcap capture, the Prometheus endpoint, the control socket, the embedded loopback dashboard server. |
| `clients/android/` | Experimental Android client: gomobile session bridge, Java `VpnService` app, Docker build/emulator test. |
| `internal/history/` | JSONL status-snapshot recorder/reader (`<config>.history.jsonl`, 5 s interval, 24 h retention) used by daemons and the dashboard chart. |
| `test/integration/` | The netns test and the soak test. Both are skipped unless `VPN_INTEGRATION` or `VPN_SOAK` is set. |
| `docs/` | The protocol specification, the threat model, the deployment guide, the audit status. |
| `configs/` | The example configurations, with every key commented. |

## Traps

- **The Android client is a VpnService shell around the same Go session.**
  `clients/android/mobile` is a gomobile-bind library: `describeConfig`
  validates the YAML and exposes `client_ip`/`mtu`; `start` wraps the
  VpnService TUN fd with `tun.OpenFD` and runs `session.NewClient` through the
  shared `internal/clientdial` dialer (the CLI uses the same package). Android
  `VpnService.Builder` must add the tunnel address and routes before
  `establish()`, so `client_ip` is mandatory on Android. The client sends that
  preferred IPv4 address in the encrypted handshake3 payload (4 bytes); the
  server honors it when the address is free and inside its subnet, otherwise
  it falls back to the next free pool address and `Status()` reports
  `ip_mismatch` with a warning. The app calls
  `addDisallowedApplication(getPackageName())` so Go's sockets bypass the VPN
  instead of looping; `VpnService.protect()` is not wired up yet. The MVP is
  IPv4-only, sets DNS to 1.1.1.1/8.8.8.8, and ignores `desync`, ctl, metrics
  and the desktop dashboard. Build/test in Docker via
  `clients/android/run-docker-test.sh`; the image needs `/dev/kvm` and, for the
  local test server, `/dev/net/tun` + `--privileged`. On WSL with a <1500 MTU
  tunnel, clamp TCP MSS (see `clients/android/README.md`) if package downloads
  stall.
- **Android multiple profiles and UX rules.** Profiles live as a JSON array in
  SharedPreferences (`profiles`, `active_profile`) and the active YAML is
  mirrored to `files/client.yaml`; `applyYaml` adds/selects by content and
  names a profile from the `server:` line (`uniqueProfileName` suffix on
  collision), switching/deleting is blocked while VPN is active, and fresh
  installs keep `activeProfile=-1` (no template profile until a QR/file/manual
  profile is added. The UI uses vector drawables in `res/drawable` (portal
  brand mark `ic_portal`, `ic_power`, `ic_qr`, `ic_file`, `ic_edit`,
  `ic_download`, `ic_upload`, `ic_ping`, `ic_log`, monochrome
  `ic_notification`) and a portal-mark adaptive launcher icon in
  `res/mipmap-anydpi-v26`/`v33` (background gradient + foreground arch with
  ember core; text-only header so the mark is not duplicated), one primary
  toggle button, and collapsed-by-default manual editor and log. Keep
  user-facing copy friendly and Russian; map Go YAML errors through `friendlyConfigError` instead of
  showing raw `go.Universe$proxyerror` text.
- **Android edge-to-edge and scanner details.** targetSdk 35 gets enforced
  edge-to-edge on Android 15/16: both activities call
  `setDecorFitsSystemWindows(false)` after `getWindow().getDecorView()` (so
  `getInsetsController()` is not null on API 30) and pad content from a
  `WindowInsets` listener; never drop that padding or the UI goes under the
  status/nav bars. Camera permission is requested by `MainActivity` before
  `ScanActivity` opens, and `ScanActivity` keeps an in-app permission panel
  with a settings button as fallback. `ScanActivity` chooses a 16:9 preview
  size and sizes its `SurfaceView` to `previewHeight:previewWidth` (camera
  rotated 90°) centered instead of matching the screen, so the preview is not
  stretched. `MainActivity` validates YAML with `Mobile.describeConfig` before
  applying imports or connecting, and the scanner ignores QR text without
  `client:` + a private key.
- **Android native libraries must stay 16 KB page-aligned.** Android 15/16
  devices with 16 KB pages (Honor Magic 8 Pro, newer flagships) reject 4 KB
  ELF-aligned `.so` files with “app not installed”. `build-apk.sh` passes
  `-ldflags "-extldflags '-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384'"`
  to `gomobile bind`, stores `lib/*.so` uncompressed (`zip -0`, manifest
  `extractNativeLibs="false"`) and uses `zipalign -f -P 16 4`; check with
  `llvm-readelf -l` (LOAD align `0x4000`) and `zipalign -c -P 16 4`. Do not
  switch back to `zip -r` or `zipalign -p 4`.
- **The Android UI/scanner uses ZXing Core only.** `clients/android/app/libs/core-3.5.3.jar`
  (Apache-2.0) is committed so the APK builds offline with javac+d8; do not add
  AndroidX or Gradle. `ScanActivity` uses the platform `Camera` API and decodes
  preview frames with ZXing; «Файл / QR» also decodes QR PNG/JPEG via
  `RGBLuminanceSource` (verified on the emulator to round-trip a config QR
  byte-for-byte). The camera preview / permission / QR flow has also been
  exercised on a physical Honor Magic 8 Pro (Android 16) with v0.3.4;
  emulator tests remain the automated regression. The UI palette matches the desktop dashboard (`#070a0e`,
  `#f2ecdd`, `#e2674c`, `#a9bb95`).
- **golang.org/x/mobile is a tool-only dependency.** `go.mod` carries a
  `tool (...)` block for `gobind`/`gomobile` and a `golang.org/x/mobile`
  require; this is what lets `gomobile bind` run from the module in Go 1.26.
  It is build-time only and not linked into `vibe-vpn`, but do not drop the
  tool block or `clients/android/build-apk.sh` fails with “gomobile bind
  requires golang.org/x/mobile in the current module”.
- **The Android Docker test needs a fresh AVD and real privileges.**
  `clients/android/run-docker-test.sh` starts a privileged container with
  `/dev/kvm`, `/dev/net/tun` and `--shm-size=2g`; the script builds the APK,
  starts a real `vibe-vpn server` in the same container and drives the emulator
  over adb (app-ops `ACTIVATE_VPN allow` for consent). On WSL with a <1500 MTU
  tunnel, apt/SDK downloads need an MSS clamp or host-network downloads; the
  committed Dockerfile already uses `Acquire::http::Pipeline-Depth=0`,
  `No-Cache` and a Debian mirror to avoid stalled apt fetches.
- **Setup presets live in two places.** `setup -mode game|stealth` and the
  one-command `server`/`client -mode` select the generated config; the
  dashboard profile editor has matching «Игра»/«Скрытность» buttons that only
  fill the form (the operator still saves). Game = explicit `transport: udp`
  on the client and zero padding/jitter/decoys/pacing; stealth = the
  camouflage defaults. Keep the two in sync and cover changes with
  `TestSetupModePresets`.
- **The dashboard is loopback-only and every `/api/` call needs the token.**
  `internal/webui.Start` rejects non-loopback listen addresses, serves
  embedded static assets with a strict CSP, and requires `X-Vibe-Token`
  (random per process, embedded as a `<meta>` in the page) via constant-time
  compare. The token guards CSRF as well as access. Config views never carry
  `private_key`/`private_key_encrypted`; `config.Save` validates before
  atomically replacing the file (canonical YAML, comments lost, secret fields
  preserved by `cmd/vpn/dashboard.go`). Put new editable fields in the
  webui view structs, the JS form, `apply*Config`, and the round-trip test.
  Connect in the dashboard reuses `spawnClientDaemon` and needs the same
  privileges as the client (root/Administrator); it polls ctl until ready and
  reports the log tail on failure. Dashboard history lives in
  `<config>.history.jsonl` (managed by `internal/history`, gitignored): the
  daemons run a `history.Recorder` from the same status closure as ctl, and
  the dashboard controller appends a fallback sample when the file is stale
  (>6 s) so older daemons still accumulate history while the page is open.
  `GET /api/history?minutes=` returns at most 360 downsampled cumulative
  samples; the frontend derives rates and treats backwards cumulative deltas
  as daemon restarts (zero, not negative). Server profiles also expose
  `GET /api/sessions`: the server daemon answers ctl `sessions` via
  `ctl.ServeCommands` with `Manager.Sessions()` JSON (authenticated sessions
  only; packet counters are atomics, `lastRecvUnix` is atomic because the
  snapshot is read outside the run loop). Client profiles hide that panel;
  remote access stays an SSH forward to the loopback dashboard.

- **An explicit transport selector selects exactly that carrier.** In
  `cmd/vpn/client.go`, `transportPlan` returns only the selected carrier
  (`udp` never dials TLS even with a `tls:` section); an empty selector
  keeps the TLS -> raw -> UDP chain. The UDP leg dials `udp_server` when
  set, otherwise `server:`; generated clients carry `udp_server` from the
  `udp_port` in `peer.txt` because the generated server listens for UDP on
  `:4433` and TLS on `:443`. `servedTransports` mirrors this on the server.
- **The first handshake message carries the session tag, not an address.**
  The client sends 4 random bytes (`randomTag`), the server rejects a first
  message whose payload is not exactly 4 bytes, and the tunnel address
  arrives later in the `assign` frame. Changing the payload length changes
  the two length constants in `handshake1` as well.
- **The length of the first handshake message is the cookie discriminator.**
  `handshake1` accepts 52 bytes, or 84 with a 32-byte cookie appended, and
  closes the session for anything else. More than 20 handshakes from one
  address inside 10 seconds makes the server ask for the cookie, which the
  client appends to message 1 and resends.
- **The replay window advances only after the AEAD authenticates.**
  `Keys.open` in `internal/session/session.go` opens the frame first, then
  calls `replay.Check` and `replay.Add`. The sequence number lives inside
  the ciphertext, so it cannot be checked before decryption; the code order
  is the safe one, and `docs/protocol.md` states the invariant as IV2.
- **The wire sequence number is 32 bits and it lives inside the
  ciphertext.** `maxWireSeq` forces a rekey before the counter wraps, and
  that guard fires whatever `rekey_after_packets` says. A rekey that fails
  leaves both sides on the old keys: the server abandons the rekey on
  timeout and keeps the old key set.
- **Data is never dropped while a rekey is in flight.** Rekey uses
  overlapping key epochs: client keeps `keys` (active), `prevKeys` (receive
  grace 15 s) and `pendingKeys` (new epoch after rekey3); server keeps
  `keys` and `prevKeys`. `encryptSend` accepts every type during rekey; the
  client promotes pending keys only when a frame authenticates under the new
  epoch (`rekey-ack`), and retries rekey1/rekey3 every 500 ms. `rekey-ack`
  is sealed with the NEW keys; duplicates of rekey3 are answered with ack
  again. If confirmation is missing for 10 s the client reconnects.
- **Batch frames are negotiated and validated.** `MsgDataBatch` is only sent
  when both sides advertised `CapBatching` via `MsgCapabilities` (server
  sends its caps right after `assign`, client right after handshake);
  older peers ignore unknown types so they never receive batches. Batch
  entries are `[len:2][packet]`, non-empty, ≤64 entries, total payload ≤
  MTU; every inner packet goes through the same source-address and MTU
  checks as `MsgData`. Payloads alias the reused `recvBuf`: `WalkBatch`
  calls handlers synchronously; test doubles like `fakeTUN` must copy.
- **Migration keeps the session, and only an authenticated frame moves it.**
  `MsgMigrate` (0x10) is sent as the first frame on a new carrier with the
  current send keys; the server (`Manager.tryMigrate`) probes authenticated
  sessions with immutable `recvKey` snapshots without touching replay state,
  then the target opens the frame through the normal replay window, sends
  `MsgMigrateAck` (0x11) on the new carrier, and only then swaps `s.t` and
  closes the old transport. Replay of a migration frame is rejected. Keys,
  sequence numbers, replay windows, addresses and rekey state survive; the
  placeholder is removed from `pending` at handoff and forwards subsequent
  frames into the target's `recvCh` until either side closes. The client
  attempts migration only when the server advertised `CapMigration`;
  otherwise it falls back to a full reconnect. Tests cover UDP -> raw TCP ->
  TLS migration and replay rejection.
- **Happy Eyeballs lives in `rotatingDialer`, not in the session layer.**
  The primary dial starts immediately, the next candidate after
  `happyEyeballsDelay` (250 ms) or immediately on dial error, the first
  success wins, and lagging successful dials are closed. `reset()` restores
  primary order after a completed handshake; migration does not reset the
  rotation. `peerCaps` is atomic because status/tests read it while the run
  loop writes it.
- **Oversized packets get ICMP PTB, not silence.** `ippkt.PTB` builds
  Fragmentation Needed (IPv4, with next-hop MTU) or Packet Too Big
  (IPv6); it never answers an ICMP error with an error. The client writes
  the PTB back to its TUN; the server queues it to the client via
  `replyCh`. Interface MTU is set for both IPv4 and IPv6 (the ipv4-only
  netsh call left IPv6 at 65535).
- **Pacing is opt-in per session.** `shaping.pacing_mbps` creates a token
  bucket (`internal/session/pacer.go`) applied only to data frames before
  sealing; 0 disables it. Pacing sleeps the session run loop, so do not
  enable it in latency-sensitive tests.
- **The server checks the source address of every tunnelled packet.**
  `handleData` parses the IPv4 header and drops the packet unless the
  source address is the one the session was assigned.
- **Seal output is a pooled buffer.** `framing.Seal` returns a buffer from a
  freelist that is not cleared by the garbage collector, and the caller
  returns it with `framing.PutWire` exactly once. A transport that keeps
  the slice after `Send` returns sees recycled memory.
- **The decrypted payload aliases a reused buffer.** `Keys.open` decrypts
  into `recvBuf` and reuses it on the next call, so a payload is only valid
  until the next frame is opened. `waitAssign` copies it for that reason.
- **Cover frames only fire when the sender is idle.** The decoy timer
  resets to a randomized interval around `decoy_interval_s`, and a real
  data frame inside that window suppresses the cover traffic.
- **SIGHUP reloads the peer list and nothing else.** The server re-reads
  the config file and calls `SetPeers` with the new allowlist. The
  listeners, the subnet, the shaping policy and the limits are taken from
  the config as it was at start.
- **The UDP server gates the first datagram from an unknown address
  statelessly before allocating anything.** `udp.Server.SetOnFirstDatagram`
  calls `Manager.AdmitFirstDatagram`, which classifies without an endpoint,
  pending slot or goroutine: an authenticated `MsgMigrate` frame under an
  existing session key is admitted; a 52-byte `handshake1` or an 84-byte one
  with an invalid cookie gets the 48-byte challenge via `reply` and is
  dropped; a valid cookie (source IP + current/previous hour window) is
  admitted to `HandleTransport`; everything else drops silently. Only then
  does `udp.Server` create the endpoint and call `onNewPeer`. Pending
  handshakes are still bounded (`max_pending_handshakes`, default 2048, 64
  per source IP) and reaped on timeout; they never consume `MaxSessions`
  slots or pool addresses: `adopt` runs after handshake3 (Noise auth +
  allowlist) and inserts into `byID`. `remove` reclaims the pending count for
  every session, authenticated or not. Stream transports keep the
  per-connection pending path and the 20-per-10s stream cookie request.
  Tests: `TestFirstDatagramCookieGateIsStateless`,
  `TestFirstDatagramRejectedIsStateless`, and the UDP session tests all run
  through the gate.
- **The metrics address must be a loopback IP.** `config.validateMetrics`
  rejects anything else at load time. The endpoint has no authentication
  and counts byte volumes, so it belongs on loopback or on a private
  monitoring network.
- **The control socket is world readable and writable.** `ctl.Serve` chmods
  it to 0666 so any local user can read the status or ask the daemon to
  stop. That is deliberate; it exposes counters and nothing else.
- **Client liveness is three keepalives, not `session_timeout`.** In
  `internal/session/client.go` the keepalive tick calls `deadAfter()` (3 ×
  keepalive, minimum 500 ms, capped by `session_timeout`) before trying
  `tryMigrate`/`reconnect`; using `session_timeout` alone left the Windows
  tunnel route blackholed for 5 minutes after a server restart. Migration
  wait is capped at 3 s. `TestDeadPeerTriggersFastReconnect` pins the fast
  dead-peer path.
- **The Windows tunnel route is recreated on a ticker and cleaned on exit.**
  On Windows `tunnelRouteMaintenance` deletes/adds the tunnel default route
  every 20 s because Windows marks next-hop routes over Wintun Dead; do not
  delete the neighbor entry or switch to an on-link route (see comments in
  `routing_windows.go`). `routing.RemoveClientRouting` (called by the client
  defer before `iface.Close`) stops that ticker and deletes the tunnel default
  route so stopping the client/service hands the default route back to the
  physical NIC immediately. Linux's implementation is a no-op.
- **Routing is done by running `ip`, `sysctl` and `nft`, not by netlink.**
  The host needs iproute2 and nftables, the calls are idempotent, and
  every function returns an error the caller only warns about.
- **`make test` runs `./internal/... ./cmd/...`.** Keep it that way: the
  tests in `cmd/vpn/` (transport selector, generated setup pair) are part
  of the suite. The stray `session.test` binary that was committed at the
  repository root is removed from the index and `*.test` is gitignored.
- **`Dockerfile.server` builds `./cmd/vpn`.** Keep the package path as is;
  fix the Dockerfile rather than moving the package.
- **Windows never sees the POSIX signals.** `cmd/vpn/signals_windows.go`
  returns channels that never fire, so `SIGUSR1` and `SIGHUP` do nothing
  there. Desync is platform-split in `internal/desync`: Linux steers via
  an nftables queue to nfqws/nfqws2, Windows via WinDivert to
  winws/winws2; zapret2 strategies (`strategy` + `lua_dir`) and legacy
  zapret1 fields both work on either platform. The `service` verb is
  Windows-only (sc.exe); Linux installs use the shipped systemd units.

## Style / safety rails

- **No cryptographic primitive of your own.** The handshake is
  `github.com/flynn/noise` with `Noise_XK_25519_ChaChaPoly_SHA256` and the
  prologue `NotVPN_1`. The prologue is part of the wire protocol: changing
  it is a protocol change and needs a matching edit in `docs/protocol.md`.
- **No plaintext structure on the wire.** The version, the message type,
  the sequence number and the payload length live inside the ciphertext.
  A new field goes inside the inner header, not in front of the nonce.
- **The `#nosec` annotations are load-bearing.** `gosec` runs in CI, and
  each annotation carries the reason the exception is safe. Removing one
  without understanding it fails the build.
- **Comments explain why.** The comments in this codebase are good and
  they carry the reasoning that the code cannot. A comment that repeats
  the line below it is noise; a comment that says why the length is 52
  bytes is the reason the next person does not break it.
- **The dependency list is short on purpose.** `flynn/noise`, `utls`,
  `x/crypto`, `x/sys`, `x/term`, `yaml.v3`, and `wintun` for Windows;
  `golang.org/x/mobile` is a tool-only `go.mod` entry for `gomobile bind`,
  and the Android app bundles ZXing Core 3.5.3 (`clients/android/app/libs/`)
  for QR decoding. Anything else needs a reason written down next to it.
- **Dual-stack.** IPv4 and IPv6 packets are tunnelled; the server verifies
  the source address against the assigned address in both families. IPv6 is
  only assigned when the server has a `subnet6` (assign frame v2; v1
  IPv4-only assignments are still parsed).
- **Do not add a plaintext header, a version byte or a fixed magic to a
  session frame.** The whole point of the framing layer is that a passive
  observer sees random bytes.

## Where the product truth lives

`PRODUCT.md` holds it. Read it before changing what the product promises,
and write the change there when the behaviour changes.
