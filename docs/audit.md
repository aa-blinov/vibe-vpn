# Verification and audit status

What has been checked automatically and what still needs a human reviewer.

Status as of v0.3.4 (`179b95f` + docs `41e1c71`). The automated list below is
what CI runs on every push; the Android emulator and physical Honor checks
were run on the development machine and are repeatable with
`clients/android/run-docker-test.sh` (emulator) plus manual sideload.

## Automated checks (run on every push)

| Check | Tool | Status |
|-------|------|--------|
| Formatting | `gofmt -l` | clean |
| Static analysis | `go vet`, `staticcheck` | 0 findings |
| Security scan | `gosec` | 0 findings (intentional items annotated `#nosec`) |
| Vulnerability scan | `govulncheck` | 0 vulnerabilities affecting code |
| Data races | `go test -race` | clean, all packages including `clients/android/mobile` |
| Android bridge test | `go test ./clients/android/mobile` (Linux) | real UDP session over a `SOCK_SEQPACKET` TUN fd, preferred-IP assignment and Stop pass |
| Fuzzing | `go test -fuzz` (framing, replay, IPv4 parse) | no crashes; run on every push (30s) and before every release (60s) |
| End-to-end | integration test with real TUN devices in a network namespace | passes |
| Performance gates | `make perf`: AEAD latency, loopback pipeline throughput, stateless cookie flood | pass with loose regression thresholds (see Performance) |
| Lossy-network gate | `make perf-netem`: real TUN + netns with `tc netem` 15 ms ± 3 ms and 1% loss each way | ICMP loss/latency and TCP throughput thresholds checked in CI |
| Wintun stress | `tests/wintun-stress.ps1` on a real Windows Wintun adapter | ICMP, HTTPS download/upload and 4-flow concurrent burst pass thresholds |
| Android APK build + emulator | `clients/android/build-apk.sh` + `test-in-docker.sh` (Docker, KVM, x86_64 Android 11) | APK built without Gradle; install, VpnService handshake, server `sessions=1`, `ping 10.77.0.1` 0% loss, graceful stop `sessions=0` pass |
| Android QR/profile checks | Docker emulator | QR PNG decodes byte-for-byte to the YAML profile; two-QR import keeps two profiles and switches active without duplication |
| Dependencies | Dependabot (go modules + GitHub Actions) | enabled; updates reviewed before merge |

## Manual verification performed

- Full client/server tunnel over real TUNs (netns), TLS transport, raw transport
  and UDP; ping through the tunnel.
- HTTPS camouflage: a browser-style TLS client gets an HTTP response from the
  same port.
- nfqws (zapret) DPI-desync of the tunnel's TCP flow; negative control
  (queue without a handler stalls the tunnel) confirms interception.
- Encrypted key storage: correct passphrase starts the server, wrong one fails
  cleanly.
- Metrics endpoint (server traffic counters, client RTT histogram), SIGHUP
  peer-list reload.
- Android v0.3.4 on a physical Honor Magic 8 Pro (Android 16, 16 KB pages):
  debug APK installs over v0.3.2 with the same signing certificate, QR profile
  import and VPN connection work on the live VPS (`10.77.0.10`), and the new
  UI/launcher icon renders correctly.
- Android edge-to-edge insets, camera permission flow, preview aspect ratio,
  QR scanner/file import, multiple server profiles and 16 KB ELF/APK alignment
  were checked on the Docker emulator and the physical Honor phone; app-side
  QR image decode is also part of the repeatable emulator checks above.

## Performance (current, linux/amd64)

- Per-frame AEAD (Seal+Open, 1200-byte payload): ~4.7 µs/frame, 2 allocs/op
  (the crypto ceiling; ~210k frames/s).
- Full client/server stack over loopback UDP with TUN:
  - round-trip (one packet in flight): ~31.5 µs/packet;
  - **sustained pipeline: ~8–9 µs/packet (~110–125k packets/s), 0 allocs/op**,
    13–15 MB/s at 100-byte packets (~1 Gbps at MTU-sized packets).
  Optimizations applied (measured step by step): single-allocation in-place
  AEAD seal, reused decryption plaintext buffer, UDP endpoint keyed by
  `netip.AddrPort` (no per-datagram string/addr allocation), batched receive
  draining in the session run loops, and GC-stable freelists for seal output
  and datagram buffers (0 allocations per packet).
- The pipeline is within ~2x of the crypto ceiling (~4.7 µs/frame); the
  remainder is UDP syscalls and goroutine scheduling. Further userspace gains
  are small and costly: recvmmsg/sendmmsg require raw syscalls (no stdlib
  support) for ~5-15%; io_uring is a data-path rewrite for ~15-30%. A kernel
  data path is the only order-of-magnitude option.
- **Regression gates (`make perf`, run in CI as `perf gates + stress`):**
  `TestPerfGateAEAD` seals and opens 20,000 1200-byte frames and fails above
  60 µs/op (observed ~1.1 µs/op locally); `TestPerfGateSessionPipeline` sends
  10,000 packets through the full client/server stack over loopback UDP with
  fake TUNs and fails below 5,000 pkt/s (observed ~665k pkt/s locally);
  `TestPerfGateFirstDatagramFlood` sends 20,000 cookie-less first datagrams
  from 8 source IPs concurrently and requires zero admitted datagrams, zero
  pending/active state and at least 5,000/s (observed ~3.0M/s locally).
  `TestFirstDatagramFloodKeepsNoEndpoints` additionally drives 1,000 rejected
  first datagrams through a real UDP socket read loop and checks the endpoint
  map stays empty before a valid datagram is admitted. The thresholds are
  deliberately loose for shared runners; they catch order-of-magnitude
  regressions, not 10-20% drift. Real-network latency/loss and Windows Wintun
  throughput still need a dedicated host benchmark.
- **Lossy-network gate (`make perf-netem`):** `TestPerfNetem` brings up the
  real server/client TUN pair in a network namespace, serves a ~2 MB HTTP
  body from the host to the client namespace through the tunnel, and applies
  `tc netem delay 15ms 3ms loss 1%` on both ends of the veth pair (~30 ms RTT
  and ~2% combined loss). Gates: ICMP loss ≤20%, average RTT ≤150 ms,
  single-flow TCP download ≥0.05 MB/s across the lossy path, and the tunnel
  answers ping afterwards.
- **Wintun stress test (`tests/wintun-stress.ps1`):** run on Windows against
  the live service with the tunnel default route active. Latest run on the
  development PC: 100/100 pings via 10.77.0.1, 0% loss, average RTT 81.2 ms
  (min 80, max 87); sequential HTTPS download 2.48 MB/s average over 3 cycles;
  upload 0.82 MB/s average over 3 cycles; 4/4 concurrent download flows,
  3.27 MB/s aggregate. Gates: loss ≤2%, avg RTT ≤250 ms, download ≥1 MB/s,
  upload ≥0.3 MB/s, all concurrent flows HTTP 200.

## What remains

- **External human review** of the protocol specification
  (`docs/protocol.md`, v0.6) and the implementation. Automated tooling does
  not replace a reviewer who can reason about the threat model.
- **Android coverage:** the APK is a debug-signed IPv4-only MVP verified on
  the Docker emulator and one physical Honor Magic 8 Pro (Android 16); a
  wider device/OEM matrix, release keystore/Play signing, Keystore-backed key
  storage, IPv6 routing and per-socket `VpnService.protect()` remain open.
- **Hybrid post-quantum handshake:** key agreement is X25519 only; a hybrid
  X25519+ML-KEM handshake is not implemented (standard Noise XK does not
  compose hybrid KEMs natively; it is a future wire-version change).
- **Long-running real-world soak/reliability testing:** CI runs a 30-second
  ping-flood soak on a netns tunnel; days-long tests across mobile/NAT paths
  still need a dedicated host.
- **On-network verification** that each transport survives the actual TSPU in
  front of a real deployment. The integration suite proves the mechanics
  (multi-transport server, client failover, `quick` lifecycle) but not that a
  given carrier (TLS/raw/UDP) passes a specific censor's filters.
