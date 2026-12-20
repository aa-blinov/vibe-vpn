# Android client

Experimental Android MVP: a `VpnService` shell around the same Go session
layer and transports as the desktop client. It is built and tested inside
Docker, including a headless x86_64 emulator with KVM, and the v0.3.4 APK has
also been installed, updated and connected on a physical Honor Magic 8 Pro
(Android 16, 16 KB pages) with QR profile import. A debug-signed APK is
attached to GitHub releases (`vibe-vpn-v0.3.4-android-debug.apk` is the
current one, built with 16 KB page-aligned native libraries for Android 15/16
devices). Install it via sideload after allowing unknown sources, then scan
the config QR with «Сканировать QR» (or pick a YAML/QR file via «Файл») and
press «Подключить». Profiles for several servers are stored and switchable via
«Профили». The UI uses the speech-diary night/paper/ember/sage palette of the
desktop dashboard.

## Layout

| Path | What it is |
| --- | --- |
| `mobile/session.go` | gomobile-bind library: `describeConfig`, `start`, `Session.status/logs/stop`. Loads client YAML, wraps the `VpnService` TUN fd as a `tun.Device`, dials through `internal/clientdial`, runs `session.NewClient`. |
| `app/` | Java `MainActivity` + `TunnelService` + `ScanActivity` (no AndroidX/Gradle): speech-diary night/paper/ember/sage UI with a custom portal-mark adaptive launcher icon, vector icons, one Connect/Disconnect button, multiple server profiles, YAML editor, camera QR scanner (`app/libs/core-3.5.3.jar`, ZXing Core Apache-2.0), YAML/QR image file import, live status/logs and foreground notification. |
| `build-apk.sh` | Builds the AAR with `gomobile bind` (16 KB ELF segment alignment for Android 15/16 devices), compiles resources with `aapt2`, packages/dex/signs the debug APK without Gradle; native libraries are stored uncompressed and `zipalign -P 16` aligned. |
| `test-in-docker.sh` | Boots the emulator, starts a real `vibe-vpn server` in the container, installs the APK, starts the VPN via `adb`, waits for the handshake and checks `ping` through the tunnel. |
| `run-docker-test.sh` | Host wrapper that builds the image/APK and runs the emulator test. |
| `Dockerfile` | Go 1.26 + gomobile, Android SDK/NDK (platform 35, build-tools 35, NDK r27), emulator and `system-images;android-30;default;x86_64`. |

## Build and test in Docker

From WSL/Linux with Docker and `/dev/kvm`:

```bash
docker build -t vibe-vpn-android clients/android
bash clients/android/run-docker-test.sh
```

The test script:

1. builds the APK (`clients/android/build/vibe-vpn-debug.apk`);
2. runs `vibe-vpn setup server/client -mode game` and starts a real UDP server
   on `0.0.0.0:4433` inside the container (the emulator reaches it as
   `10.0.2.2`);
3. boots the headless emulator (`-no-window -gpu swiftshader_indirect` with
   `/dev/kvm`), installs the APK and pushes a client YAML with
   `client_ip: 10.77.0.2`;
4. grants the VPN app-op (`appops set com.vibevpn.android ACTIVATE_VPN allow`),
   launches `MainActivity --ez autostart true`, waits for `"connected":true`
   in logcat and pings the tunnel gateway `10.77.0.1` through the VPN.

Build only the APK:

```bash
docker run --rm -v "$PWD:/src" -w /src -v vibe-go-mod:/go/pkg/mod \
    vibe-vpn-android bash clients/android/build-apk.sh
```

Run an interactive emulator for debugging:

```bash
docker run --rm -it --device /dev/kvm --device /dev/net/tun --privileged --shm-size=2g \
    -v "$PWD:/src" -w /src vibe-vpn-android bash
# inside the container:
emulator -avd vibe -no-window -no-audio -no-boot-anim -gpu swiftshader_indirect -accel on &
adb wait-for-device
```

If WSL has a tunnel MTU below 1500 (for example 1280 while a VPN is active)
and apt/Docker pulls stall in TLS handshakes, clamp MSS on the WSL host or
give containers a 1280 MTU network:

```bash
sudo iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
```

## Configuration on Android

`client_ip` is required on Android: `VpnService.Builder` must add the tunnel
address and routes before `establish()`, while the desktop client learns its
address during the handshake. The client puts `client_ip` into the encrypted
handshake3 payload as a preferred IPv4 address; the server honors it when the
address is free and inside its subnet, and otherwise falls back to the next
free pool address. In the fallback case the session still runs and `Status()`
reports `"ip_mismatch":true` with a log warning, but the TUN address will not
match.

Example minimal UDP config:

```yaml
client:
  server: 203.0.113.1:4433
  transport: udp
  udp_server: 203.0.113.1:4433
  private_key: <base64>
  server_public_key: <base64>
  client_ip: 10.77.0.2
  mtu: 1280
  keepalive_interval: 10
  session_timeout: 300
  setup_routing: false
  setup_dns: false
  shaping:
    padding: none
```

The app reads the YAML from its internal `files/client.yaml` or the editor on
the screen. Profiles are saved as a list (SharedPreferences JSON) so several
servers can be kept: scanning a QR or importing a file adds a profile named by
its server address (or selects the existing identical one), «Профили» lets
the operator switch the active server or delete the current profile (blocked
while the VPN is active), and the active profile is copied to
`files/client.yaml` for the daemon. Fresh installs show no fake profile until
a QR/file/manual profile is added. «Сканировать QR» asks for camera permission on the main screen,
then opens the scanner (ZXing Core) with a preview fitted to the camera aspect
ratio; only QR text containing a `client:` config with a private key is
accepted, other QR codes are ignored with a hint. «Файл / QR» uses the system
file picker to import a YAML file or decode a QR PNG/JPEG image, and the
profile is validated through the Go bridge before connecting (invalid text
such as a bare number is rejected with a Russian hint instead of a raw Go
error). The QR contains the YAML config text itself. Keys stay in app-private
storage; encrypted `private_key_encrypted` is supported via the passphrase
field. System bar insets are applied explicitly on Android 15/16 edge-to-edge. TLS is supported by the bridge, but
`tls.ca` must point to a file readable inside the app sandbox (for example
pushed with `adb shell run-as com.vibevpn.android ...`), or use
`tls.insecure: true` for lab servers only.

## Current limitations (MVP)

- IPv4 only on Android: only `0.0.0.0/0` is routed into the TUN; IPv6 is not
  tunnelled yet. DNS resolvers are set to `1.1.1.1` and `8.8.8.8` through the
  tunnel.
- The app excludes itself with `addDisallowedApplication` so Go's dialer does
  not loop into the VPN. Per-socket `VpnService.protect()` is not wired up.
- No `Dashboard`, `quick`, `desync`, kill-switch or system DNS proxy settings
  yet; the YAML fields for routing/desync are ignored with log notes.
- Private keys are stored as plaintext YAML in app-private storage unless the
  config uses `private_key_encrypted`; Android Keystore integration is future
  work.
- No always-on VPN provisioning or per-app split tunnelling UI yet (the system
  VPN settings can still enable always-on for this app).
