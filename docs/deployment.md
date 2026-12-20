# Deployment: CDN masking and transport redundancy

This guide covers two things that make the tunnel harder to block and more
resilient in front of network-level censorship (e.g. TSPU in front of a
European server):

1. **CDN / reverse-proxy masking** — put the TLS listener behind a real web
   edge so the public `:443` looks like ordinary HTTPS.
2. **Transport redundancy** — serve several transports at once and let the
   client fall back between them automatically.

## 1. CDN / reverse-proxy masking

The `tlsx` browser mode already imitates a real browser: a Chrome/Firefox
ClientHello (via uTLS), SNI = your real domain, ALPN `http/1.1`, and the
tunnel is selected by a 4-byte magic sequence written *inside* the encrypted
TLS stream. To a passive observer the connection is indistinguishable from
browsing HTTPS.

Because the tunnel is selected inside the TLS stream (not by a URL path), a
normal HTTP terminating proxy (nginx `http{}`, Caddy) will not work — it would
see the magic bytes as an HTTP request and interfere. Use a **TCP passthrough**
instead:

### Option A — nginx `stream` (TCP passthrough)

See `deploy/nginx-stream.conf`. In short:

- nginx owns the public `:443`, holds a real Let's Encrypt certificate and
  forwards raw TCP to the vibe-vpn TLS listener on an internal port
  (e.g. `127.0.0.1:1443`).
- `vibe-vpn server` config:
  ```yaml
  server:
    tls:
      listen: 127.0.0.1:1443   # not public — nginx owns 443
      cert: /etc/vibe-vpn/server.crt
      key: /etc/vibe-vpn/server.key
  ```
- The client still connects to `vpn.example.com:443` and pins `server.crt`
  (generate it for the real domain so SNI matches).

### Option B — Cloudflare Spectrum

Spectrum is a managed TCP/UDP passthrough. Point a Spectrum app at
`vpn.example.com:443` with the origin set to your VPS; Spectrum forwards the
bytes untouched, so the tunnel works unchanged and the edge IPs are
Cloudflare's (which RKN cannot simply block). Same server config as Option A.

### Option C — direct, with a real certificate

If you do not need a CDN, the simplest robust setup is to run vibe-vpn
directly on the public `:443` with a Let's Encrypt certificate for your real
domain and set `tls.server_name` / SNI to that domain. This is the default
`vibe-vpn setup server` behavior.

## 2. Transport redundancy

The server can listen on UDP, TLS and raw TCP **at the same time** (they are
independent listeners). The client tries its transports in order on every
reconnect and falls back to the next one if the current is unreachable or
blocked.

### Server — enable several transports

```yaml
server:
  listen: 0.0.0.0:443     # UDP rendezvous on 443 (UDP and TCP share the port)
  tls:
    listen: 0.0.0.0:443   # TLS on TCP 443 alongside the UDP listener
    cert: /etc/vibe-vpn/server.crt
    key: /etc/vibe-vpn/server.key
  raw:
    listen: 0.0.0.0:4444  # obfs4-style raw TCP black hole
```

### Client — fallback chain

```yaml
client:
  server: vpn.example.com:443      # TLS primary
  raw_server: vpn.example.com:4444 # raw TCP fallback
```

### Game and stealth presets

Generate a gaming-oriented client (or the matching server) with `-mode game`:

```bash
sudo ./bin/vibe-vpn client --server vpn.example.com:443 --peer /etc/vibe-vpn-server \
  --out /etc/vibe-vpn-client --mode game
```

`-mode game` writes `transport: udp` and disables padding (`padding` empty /
`none`), jitter, decoy frames and pacing on the generated config; the same
flag on `setup server` zeroes the server's shaping. `-mode stealth` (default)
keeps the camouflage defaults (`padding: web`, `jitter_max_ms: 20`,
`decoy_interval_s: 2` on the client; `bucket: 128`, `decoy_interval_s: 2` on
the server). The dashboard's «Формирование трафика» section has the same
«Игра» / «Скрытность» preset buttons. For games prefer UDP, a wired link and
a VPS geographically close to the game servers; keep `pacing_mbps: 0`;
pacing intentionally delays data frames and is not for low-latency traffic.

On each (re)connect the client tries TLS first, then raw TCP. If TLS is
blocked but raw TCP passes, the tunnel comes up over the fallback without any
manual action.

> **UDP/TCP on the same port:** Linux allows a TCP socket and a UDP socket to
> both bind `:443`. The rendezvous-on-443 idea is to make UDP look like QUIC,
> which rides UDP/443 and is broadly allowed by middleboxes.

## 3. DPI desync of the tunnel's own flow

Desync hides the tunnel's own TCP connection (the TLS ClientHello to the
server), not other traffic. Two zapret generations are supported:
legacy zapret1 (`dpi_desync`/`split_pos`/`fooling` fields) and zapret2
(`strategy` + `lua_dir`, a `--lua-desync` profile plus the lua files it
needs). Linux steers packets with an nftables queue to `nfqws`/`nfqws2`;
Windows steers them with WinDivert to `winws`/`winws2`, no nftables
involved. Desync only applies to TCP carriers (tls/raw); on the UDP
carrier there is no tunnel TCP flow to steer.

`vibe-vpn desync test -config client.yaml` tries the configured strategy
plus built-in zapret2 presets (and the legacy fields) against the
configured server endpoint, one TLS probe per strategy, and reports
which profiles let the ClientHello through from the current network.
Run it as root/Administrator — starting the zapret binary is privileged.
Strategies rot quickly as DPI learns them, so treat the presets as
starting points and re-run the test when a profile stops working; the
zapret-discord-youtube project is a good place to watch current
TSPU-effective profiles.

On Windows the client can also run as a service instead of an elevated
console: `vibe-vpn service install -config client.yaml` creates an
auto-start LocalSystem service (with restart-on-failure), and
`service status`/`service uninstall` manage it. The service runs the
config given at install time; edit that file and restart the service to
change settings. Linux keeps using the shipped systemd units.

## 4. Local dashboard

`vibe-vpn dashboard -config client.yaml` (or a server config) serves an
embedded web dashboard on `http://127.0.0.1:8787` by default. Use
`-listen 127.0.0.1:PORT` to change the loopback port; non-loopback addresses
are rejected on purpose. The page shows live status from the control socket,
throughput, RTT and counters, the tail of `<ctl>.log`, and lets the client
connect/disconnect and edit the profile. Connect starts the client daemon
directly with the same privileges as `vibe-vpn client` (root on Linux,
Administrator on Windows), while Disconnect goes through the control socket.
Saving configuration validates the result with the normal config validator;
private keys stay in the file and are not shown in the browser. Remote access
is not supported: tunnel to it with ssh port-forwarding if needed.

History: the client and server daemons append a compact status snapshot every
5 seconds to `<config>.history.jsonl` next to the configuration file (mode
0600, compacted hourly, 24 hour retention). The dashboard reads it through
`GET /api/history?minutes=...` and offers 15 min / 1 h / 6 h / 24 h ranges, so
the throughput chart survives reloads and dashboard restarts. If the daemon
is an older binary without the recorder, the dashboard appends its own
snapshot while open (as long as the file has no sample newer than 6 seconds).
The history file contains traffic counters and timestamps only, no keys or
payloads; add `*.history.jsonl` to your backups/ignore policy accordingly.

Server dashboard: run it on the server with its config (root is needed because
the config and ctl socket are root-owned):

```bash
sudo vibe-vpn dashboard --config /etc/vibe-vpn/server.yaml --listen 127.0.0.1:8787
```

The server view shows aggregate counters, the same history chart and a
**connected clients** table fed by the daemon's ctl `sessions` command (tunnel
IPv4/IPv6, client key fingerprint, remote socket address, connection age and
last activity, traffic and packet counters, drops). The profile editor edits
the server YAML remotely; listener/subnet changes apply after a server
restart, while a changed `peers` allowlist can be reloaded with SIGHUP. The
dashboard deliberately listens on loopback only and its token is embedded in
the served page, so do not expose it directly to the internet. For remote
access, tunnel the port over SSH and open the local end in your browser:

```bash
ssh -L 8788:127.0.0.1:8787 ubuntu@your-server
# then open http://127.0.0.1:8788/
```

## 5. Android client

The experimental Android `VpnService` client lives in `clients/android` and is
released as a debug-signed APK (`vibe-vpn-v0.3.4-android-debug.apk` on the
v0.3.4 GitHub release, Android 8+, 16 KB-page-aligned). Install it by
sideload, allow unknown sources, and import a client profile by scanning a QR
code (`Сканировать QR`) or choosing a `.yaml`/QR image (`Файл`). Profiles for
multiple servers are stored in the app (`Профили`), the active one is copied
to app-private `files/client.yaml`, and the connection button requests the
system VPN permission.

The client YAML must contain `client_ip` (for example `10.77.0.10`); the
client sends it as a preferred IPv4 hint in the encrypted handshake3 payload
and the server honors it when the address is free. The app is IPv4-only on
Android, sets DNS to 1.1.1.1/8.8.8.8 and excludes itself from the VPN with
`addDisallowedApplication`; see `clients/android/README.md` for the Docker/KVM
emulator test and limitations. The server needs no special Android setting
beyond accepting the client's public key (non-empty `peers` or the documented
pairing-first empty allowlist) and having UDP or TLS reachable.

## 6. What still needs a human on a real network

The configuration and unit/integration tests here prove the mechanics (server
serves multiple transports; client fails over). They do **not** prove that a
given transport survives the actual TSPU in front of a European VPS — that
depends on which IPs and protocols are blocked. Verify from a real Russian
ISP/mobile network and adjust the transport order accordingly.
