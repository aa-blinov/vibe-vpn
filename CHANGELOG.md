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

## 0.1.0 — 2026

### Added

- The first release. What it does, in one paragraph, and what a user can
  do with it that they could not do before.
