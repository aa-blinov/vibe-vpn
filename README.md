# vibe-vpn

vibe-vpn builds a point-to-point dual-stack tunnel between a Linux server
and a client, and keeps the carrier under that tunnel separate from the
session above it. The tunnel runs over UDP, over TLS with a browser-shaped
ClientHello, or over a bare TCP port that answers with random bytes, and any
of the three can be swapped without touching the handshake or the keys. It is
a research prototype for traffic-shaping experiments, and the threat model
under `docs/` states plainly where the guarantees stop.

[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Build](https://github.com/aa-blinov/vibe-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/aa-blinov/vibe-vpn/actions/workflows/ci.yml)
[![Pages](https://img.shields.io/badge/GitHub%20Pages-live-brightgreen)](https://aa-blinov.github.io/vibe-vpn/)

**Project page (paper-style overview, evaluation and citations):**
<https://aa-blinov.github.io/vibe-vpn/>

---

## Quick start

Two Linux machines with root and `/dev/net/tun`: one on a public host, one
on the client.

```bash
make build
```

On the server, which writes the key, a self-signed certificate and
`server.yaml`, then starts listening:

```bash
sudo ./bin/vibe-vpn server --domain vpn.example.com --out /etc/vibe-vpn-server
```

Copy `/etc/vibe-vpn-server` to the client machine. On the client, which
generates its own key, writes `client.yaml` and connects:

```bash
sudo ./bin/vibe-vpn client --server vpn.example.com:443 --peer /etc/vibe-vpn-server --out /etc/vibe-vpn-client
```

Check it from the client machine:

```bash
ping 10.77.0.1
```

`10.77.0.1` is the server's tunnel gateway, the first usable address of the
default `10.77.0.0/16` subnet.

Two presets cover the common trade-offs: `-mode stealth` (the default) keeps
the anti-fingerprinting shaping (`padding: web` + jitter + decoy frames on the
client, `bucket` + decoys on the server), while `-mode game` generates a
low-latency profile: explicit `transport: udp` on the client and zero padding,
jitter, decoys and pacing on both sides. Setting a `-mode` on a one-command
run (`vibe-vpn server -mode game` / `vibe-vpn client -mode game`) passes it to
the generated config. The dashboard profile editor offers the same two
presets as buttons in the shaping section.

`vibe-vpn.sh` asks the same questions interactively and can install the
systemd unit for you:

```bash
./vibe-vpn.sh server    # on the server
./vibe-vpn.sh client    # on the client
```

Releases are published for linux/amd64, linux/arm64 and windows/amd64 as
tarballs, `.deb`, `.rpm` and a Windows zip. The installer picks the latest
release and verifies its SHA-256:

```bash
curl -fsSL https://aa-blinov.github.io/vibe-vpn/install | bash
```

| Platform | Role | What it needs |
| --- | --- | --- |
| Linux | server and client | root, `/dev/net/tun`, `iproute2`, `nftables` for NAT |
| Windows | client only | Administrator, `wintun.dll` beside the binary |
| Android | client only (experimental) | VpnService consent; build/test in Docker per `clients/android/README.md` |

The server is Linux-only. The Windows client runs the same protocol, the
same session layer and the same three carriers.

## What it does

- **Carries IPv4 and IPv6 through a TUN device.** The client and the server
  each open a tunnel interface, and the server hands the client an address
  out of a pool inside the tunnel subnet, plus a ULA address from `subnet6`
  when configured (source addresses are verified on the server for both
  families). The server can also answer DNS on the tunnel gateway, so
  clients resolving via the gateway get DNS through the tunnel.
- **Encrypts with the Noise protocol.** The handshake is
  `Noise_XK_25519_ChaChaPoly_SHA256`: X25519 key agreement,
  ChaCha20-Poly1305 for every frame, SHA-256 for the transcript, and
  `crypto/rand` for every nonce and ephemeral. No cryptographic primitive is
  implemented in this repository.
- **Keeps the wire structureless.** A session frame is a 12-byte random
  nonce followed by a ChaCha20-Poly1305 ciphertext. The message type, the
  sequence number and the payload length live inside the ciphertext, so
  nothing on the wire has a fixed shape.
- **Rejects replays and out-of-order frames.** The receiver keeps an
  RFC 6479-style sliding window of 2048 sequence numbers, and advances it
  only after a frame authenticates.
- **Rotates the keys without dropping traffic.** After a configured number
  of packets or seconds (jittered ±20%), the client runs a fresh Noise
  handshake inside the live session. Data keeps flowing under the old keys
  until the server confirms the new epoch; the previous epoch remains
  accepted for a 15 s grace period so frames reordered across the switch
  still authenticate, then both sides use the new keys and sequence space.
- **Recovers on its own.** A tunnel with no authenticated frames for three
  keepalive intervals (minimum 500 ms, never longer than `session_timeout`)
  is treated as a dead path: the client tries transport migration and then a
  full reconnect instead of blackholing the route for minutes after a server
  restart. A session with no traffic for `session_timeout` seconds is closed
  on the server, and a client that comes back with the same static key gets
  its previous address back.
- **Shapes the traffic.** Padding policies (`none`, `pad`, `bucket`,
  `random`, `web`), a random delay before each send, encrypted cover
  frames when the sender is idle, and optional token-bucket pacing
  (`pacing_mbps`). Small queued packets are packed into one authenticated
  `data-batch` frame when both peers advertise the capability (negotiated
  after the handshake; older peers never receive a batch). The `web` policy
  samples wire sizes from the distribution of real TLS records. `setup` and
  the dashboard expose two presets over these knobs: `stealth` keeps the
  camouflage defaults, `game` sets `transport: udp` and zeroes padding,
  jitter, decoys and pacing for low-latency traffic.
- **Explains oversized packets.** Interface MTU is applied to both IPv4 and
  IPv6; a packet too large for the tunnel gets an ICMP Fragmentation Needed
  (IPv4) or Packet Too Big (IPv6) reply carrying the tunnel MTU instead of
  being silently dropped.
- **Carries the tunnel over UDP, TLS or bare TCP.** The TLS carrier imitates
  a browser ClientHello through uTLS and answers probes with a real HTTP
  response. The raw carrier has no banner, no ALPN and no handshake of its
  own, and the server closes a connection whose Noise handshake never
  completes.
- **Falls back between carriers.** The client races its configured
  transports with a staggered Happy Eyeballs dial (250 ms delay, immediate on
  error), closes losing connections, and if a carrier connects but its
  handshake fails, rotates to the next one instead of retrying the broken
  primary forever; a completed handshake restores the primary order.
- **Migrates a live session between carriers.** When the current carrier
  fails, an authenticated `migrate` frame moves the existing Noise session to
  a fresh UDP, TLS or raw TCP carrier without a new handshake. Keys, replay
  windows, assigned addresses and rekey state survive the switch; a replayed
  migration frame is rejected and a failed migration falls back to a full
  reconnect.
- **Ships a local web dashboard.** `vibe-vpn dashboard -config client.yaml`
  serves a loopback-only control deck at `http://127.0.0.1:8787` with live
  throughput, RTT, counters, logs, Connect/Disconnect and a validated profile
  editor for client and server configs. The JSON API requires a per-process
  token embedded in the page, and private keys never leave the config file.
  The client/server daemon also records a snapshot every 5 s to
  `<config>.history.jsonl` (0600, 24 h retention), so the throughput chart has
  selectable 15 min / 1 h / 6 h / 24 h history across page reloads and
  dashboard restarts even when the dashboard was closed. On a server profile
  the same dashboard lists connected clients (tunnel IP/IPv6, key fingerprint,
  remote address, uptime, traffic, packets, drops) via the ctl `sessions`
  command. The dashboard stays loopback-only; for remote administration run it
  on the server and tunnel it: `ssh -L 8788:127.0.0.1:8787 ubuntu@vps`, then
  open `http://127.0.0.1:8788/`.
- **Runs as a service.** `vibe-vpn quick up|down|status` manages the client
  as a background daemon, systemd units ship for both roles, and
  `vibe-vpn status` reads a running daemon through a control socket.
- **Reports.** A statistics line every `stats_interval` seconds, a snapshot
  on `SIGUSR1`, a peer-allowlist reload on the server's `SIGHUP`, and a
  Prometheus endpoint on `/metrics` bound to a loopback address.
- **Desyncs DPI on the client.** The client steers its own TCP flow
  through zapret — an nftables queue to `nfqws`/`nfqws2` on Linux,
  WinDivert to `winws`/`winws2` on Windows — with legacy zapret1 modes
  or zapret2 `--lua-desync` strategy profiles, so the connection to the
  server is harder for a passive inspector to recognise.
  `vibe-vpn desync test` tries strategy presets against the configured
  server endpoint, and `vibe-vpn service install` runs the Windows
  client as a service instead of an elevated console.
- **Has native desktop clients.** A WPF client for Windows
  (`clients/windows`) and a GTK4 client for Linux (`clients/linux`)
  pick a config, connect through the service, and poll the client's
  ctl socket for live status; `vibe-vpn ssh` ensures the tunnel is up
  and then execs the system OpenSSH client.
- **Ships an experimental Android client.** `clients/android` reuses the
  same Go session layer through gomobile bind inside a `VpnService` app
  styled in the desktop dashboard's night/paper/ember/sage palette: YAML
  editor, camera QR scanner and QR-image/YAML file import (ZXing Core),
  connect/disconnect, live status/logs and a foreground notification. The app
  excludes itself from the VPN so the Go dialer reaches the server, requires
  `client_ip` because Android configures TUN routes before the handshake, and
  is IPv4-only for now (see `clients/android/README.md`).
  `clients/android/run-docker-test.sh` builds the APK and runs it in a
  headless x86_64 emulator inside Docker against a real server in the same
  container, checking the handshake, the server's session list, ping through
  the tunnel and a graceful stop. APKs from v0.3.2 use 16 KB-page-aligned
  native libraries for Android 15/16 devices; v0.3.4 was additionally
  installed, updated and connected with QR profile import on a physical Honor
  Magic 8 Pro (Android 16).

## How it works

```
  TUN device            session layer                framing            transport
  ┌──────────┐  IP      ┌──────────────────┐          ┌───────────┐      ┌──────────┐
  │ packets  │ ──────► │ Noise XK handshake│ ──────► │ AEAD      │ ───► │ udp      │
  │          │          │ keys, sequence   │  frames │ padding   │      │ tls      │
  │          │ ◄────── │ replay window    │ ◄────── │ jitter    │ ◄─── │ raw tcp  │
  └──────────┘          └──────────────────┘          └───────────┘      └──────────┘
```

The boundary that makes the project work is the transport interface in
`internal/transport/transport.go`:

```go
type Transport interface {
    Send([]byte) error
    Receive() ([]byte, error)
    Close() error
}
```

The session layer never touches a socket, a buffer, the MTU or a padding
policy. A new carrier is one file that satisfies this interface, and
`framing.Jitter` wraps any carrier with a random delay.

A session frame on the wire:

```
[nonce: 12 random bytes][ChaCha20-Poly1305 ciphertext]
```

and the plaintext inside that ciphertext:

```
[session tag: 4][type: 1][seq: 4][payload length: 2][payload][padding...]
```

The AEAD associated data is empty, so the tag, the type, the sequence number
and the length are all authenticated by the ciphertext. The length field is
what tells the receiver how much of the tail is padding.

| Type | Value | Direction | Payload |
| --- | --- | --- | --- |
| handshake1 | `0x01` | client to server | raw Noise XK message 1, carries the session tag |
| handshake2 | `0x02` | server to client | raw Noise XK message 2 |
| handshake3 | `0x03` | client to server | raw Noise XK message 3, carries the client static key and an optional 4-byte preferred IPv4 address |
| data | `0x04` | both | an IPv4 or IPv6 packet |
| keepalive | `0x05` | both | an 8-byte timestamp the server echoes back |
| close | `0x06` | both | an authenticated close |
| rekey1..3 | `0x07`..`0x09` | both | a fresh Noise handshake inside an AEAD frame |
| assign | `0x0A` | server to client | IPv4 prefix/address/gateway, then IPv6 prefix/address/gateway (v2; v1 IPv4-only still accepted) |
| decoy | `0x0B` | both | cover traffic, authenticated and discarded |
| cookie | `0x0C` | server to client | raw 48-byte challenge (32-byte cookie + filler) |
| rekey-ack | `0x0D` | server to client | AEAD frame sealed with the new epoch |
| capabilities | `0x0E` | both | AEAD frame, `[flags:1]` (batching bit 0, migration bit 1) |
| data-batch | `0x0F` | both | AEAD frame, repeated `[len:2][IP packet]`, non-empty, ≤64 entries, total payload ≤ MTU |
| migrate | `0x10` | client to server | AEAD frame, empty payload, first frame on a new carrier |
| migrate-ack | `0x11` | server to client | AEAD frame, empty payload, sent on the new carrier |

The three handshake messages are raw Noise messages with no framing at all;
everything after them is an AEAD frame. The client pins the server's static
public key, the server may keep an allowlist of client keys, and the server
assigns the tunnel address in the first encrypted frame. The optional 4-byte
preferred IPv4 payload in handshake3 is a hint from newer clients (the Android
client uses it because VpnService needs `client_ip` before `establish()`);
older clients send an empty payload and older servers ignore it, while the
server falls back to the pool when the hint is invalid or taken.

| Path | What it holds |
| --- | --- |
| `cmd/vpn/` | The CLI: `server`, `client`, `setup`, `enroll`, `keygen`, `certgen`, `status`, `dashboard`, `quick`. |
| `internal/crypto/` | The Noise handshake wrapper, key encoding, passphrase-encrypted keys, handshake cookies. |
| `internal/clientdial/` | Transport selection and Happy Eyeballs dialer shared by the CLI and Android bridge. |
| `internal/session/` | The session state machine, the server session manager, the address pool, the statistics. |
| `internal/framing/` | The wire format, the padding policies, the jitter decorator. |
| `internal/protocol/` | Message types and the anti-replay sliding window. |
| `internal/transport/` | The `Transport` interface and the UDP, TLS and raw TCP carriers. |
| `internal/tun/` | The Linux TUN device, the Windows Wintun adapter and the Android fd adapter. |
| `clients/android/` | Experimental Android `VpnService` client, gomobile bridge and Docker emulator test. |
| `internal/routing/` | TUN addresses, routes, IPv4 forwarding and nftables NAT, run through `ip`, `sysctl` and `nft`. |
| `internal/desync/` | The nfqws integration for DPI desync of the tunnel's own TCP flow. |
| `internal/ippkt/`, `internal/pcap/`, `internal/metrics/`, `internal/ctl/`, `internal/webui/` | IPv4 header parsing, pcap capture, the Prometheus endpoint, the control socket and the embedded local dashboard. |
| `docs/` | The protocol specification, the threat model, the deployment guide and the audit status. |

## Configuration

Both roles read one YAML file with a `client:` or a `server:` section. The
examples in `configs/` carry every key with a comment.

| Key | Default | What it does |
| --- | --- | --- |
| `server` | none | Required. The server address as `host:port`. |
| `private_key` / `private_key_encrypted` | none | Exactly one is required. The encrypted form is a `vibe-vpn keygen -encrypt` blob. |
| `server_public_key` | none | Required. The server's X25519 public key, pinned by the client. |
| `transport` | empty | `udp`, `tls` or `raw`. Empty tries TLS (when a `tls:` section is present), then raw, then UDP. An explicit value selects exactly that carrier. |
| `udp_server` | `server` | UDP endpoint `host:port` when it differs from `server` (the generated server listens for UDP on `:4433`, TLS on `:443`). |
| `mtu` | `1280` | Tunnel MTU. Must be between 576 and 65535. |
| `client_ip` | empty | A preferred address inside the server subnet. |
| `keepalive_interval` | `20` | Seconds between keepalives. Must be smaller than `session_timeout`. |
| `session_timeout` | `300` | Seconds of silence before the session is dropped. |
| `rekey_after_packets` | `268435456` | Packets in a key's lifetime before a rekey. |
| `rekey_after_seconds` | `120` | Seconds in a key's lifetime before a rekey. |
| `setup_routing` | `false` | Configure the TUN address and the routes on start. |
| `setup_dns` | `false` | Point the system resolver at the tunnel gateway (needs `setup_routing` and server `dns`). |
| `kill_switch` | `false` | Fail closed (Linux nftables): only tunnel, loopback and server egress allowed. On Windows currently unsupported — see docs. |
| `raw_server` | empty | A `host:port` for the bare TCP fallback carrier. |
| `stats_interval` | `15` | Seconds between statistics lines. |
| `metrics` | empty | A loopback address for the Prometheus endpoint. |
| `ctl` | empty | The unix socket for `vibe-vpn status` and `vibe-vpn quick`. |
| `tls.server_name` | the host part of `server` | SNI and the name the certificate must carry. |
| `tls.ca` | none | The PEM bundle the server certificate is checked against. |
| `tls.insecure` | `false` | Skip certificate verification. |
| `tls.fingerprint` | `chrome` | `chrome`, `firefox` or `legacy`. |
| `desync.enabled`, `desync.nfqws`, `desync.dpi_desync`, `desync.split_pos`, `desync.fooling` | off, `/usr/local/bin/nfqws`, `split2`, `2`, none | Legacy zapret1 desync policy for the tunnel's own TCP flow. |
| `desync.strategy`, `desync.lua_dir` | empty | Zapret2 `--lua-desync` profile (e.g. `multisplit:pos=1`) and the directory holding `zapret-lib.lua`/`zapret-antidpi.lua`. When set, overrides the legacy fields on Linux (`nfqws2`) and Windows (`winws2`). |

| Key | Default | What it does |
| --- | --- | --- |
| `listen` | `0.0.0.0:4433` | The UDP listener. |
| `tls.listen` | none | The TLS listener, with `tls.cert` and `tls.key`. |
| `raw.listen` | none | The bare TCP listener, which runs beside the other two. |
| `private_key` / `private_key_encrypted` | none | Exactly one is required. |
| `interface` | `vpn0` | The server's tunnel interface. |
| `subnet` | `10.77.0.0/16` | The tunnel subnet. Its first address is the gateway. |
| `subnet6` | `fd00:77::/64` | The IPv6 ULA tunnel subnet (empty disables IPv6). |
| `dns` | empty | Upstream resolver `host:port`; when set the server answers DNS on the gateway `:53`. |
| `outbound_interface` | `eth0` | The interface the NAT rule sends traffic out of. |
| `nat` | `false` | Install the nftables masquerade. The generated `server.yaml` sets it to `true`. |
| `peers` | empty | Optional client allowlist of base64 public keys. Empty means any client with a valid Noise static key may connect: the pairing-first prototype default, with a startup warning. Use `vibe-vpn enroll` or list keys here to restrict production access. |
| `max_sessions` | `1024` | Concurrent authenticated sessions. A `/24` subnet holds 253 addresses, so a `/16` is needed for 1024. Unauthenticated handshakes are bounded separately and never consume these slots or addresses. |
| `max_pending_handshakes` | `2048` | Cap on unauthenticated pending handshakes (at most 64 per source address); reaped on the handshake timeout. |
| `mtu` | `1280` | Tunnel MTU. |
| `keepalive_interval` | `20` | Seconds between keepalives. |
| `session_timeout` | `300` | Seconds of silence before a session is dropped. |
| `stats_interval` | `15` | Seconds between statistics lines. |
| `metrics` | empty | A loopback address for the Prometheus endpoint. |
| `ctl` | empty | The unix socket for `vibe-vpn status`. |
| `debug` | empty | A path prefix; the tunnel traffic is written to `<prefix>.pcap`. |

The `shaping:` section is the same on both sides, and each side shapes only
its own sends:

| Key | Default | What it does |
| --- | --- | --- |
| `padding` | `none` | `none`, `pad`, `bucket`, `random` or `web`. |
| `pad_to` | none | The target wire size for `pad`. |
| `bucket` | none | The multiple the wire size is rounded up to for `bucket`. |
| `rand_max` | none | The padding ceiling for `random`. |
| `decoy_interval_s` | `0` | How long the sender may stay silent before it emits a cover frame. |
| `jitter_max_ms` | `0` | The largest random delay added before a send. |
| `pacing_mbps` | `0` | Token-bucket cap on outbound data frames in Mbit/s; 0 disables pacing. |

## Development

```bash
make build         # build ./bin/vibe-vpn
make test          # unit tests, ./internal/... ./cmd/...
make cover         # the same suite with per-package coverage
make perf          # AEAD, loopback pipeline and cookie-flood perf gates
make perf-netem    # real TUN + netem delay/loss perf gate (root)
make vet           # go vet ./...
make integration   # real TUN devices in a network namespace (root)
make soak          # a 30-second ping flood against a live tunnel (root)
make install       # the binary, the systemd units and the example configs
```

`make integration`, `make soak` and `make perf-netem` need root, `iproute2`,
`nftables` and `/dev/net/tun`; `perf-netem` also needs `tc` with `netem` and
`curl`. The Windows Wintun stress test runs against the live client service:
`powershell -File tests\wintun-stress.ps1 -ConfigPath dist\client\client.yaml -Exe dist\vibe-vpn.exe`. `make test` covers the packages under `internal/` and
`cmd/vpn/`.

CI runs `gofmt`, `go vet`, `staticcheck`, `gosec`, `govulncheck`, the unit
tests under the race detector, three fuzz targets and the integration test
on every pull request.

## Citing

If you use this work, please cite the project page / specification.
Machine-readable metadata is in [CITATION.cff](CITATION.cff) (GitHub renders
a “Cite this repository” button from it):

```bibtex
@misc{blinov2026vibevpn,
  author = {Alexander Blinov},
  title  = {vibe-vpn: A Transport-Agnostic VPN Protocol with a
            Structureless Wire Format},
  year   = {2026},
  how    = {Research prototype and protocol specification v0.2},
  url    = {https://github.com/aa-blinov/vibe-vpn}
}
```

## License

MIT, © Alexander Blinov. See [LICENSE](LICENSE).
