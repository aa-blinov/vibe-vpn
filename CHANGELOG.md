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

- Nothing yet.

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
