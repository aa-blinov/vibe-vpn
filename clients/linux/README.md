# vibe-vpn-ui (Linux)

A small GTK4 front-end for the `vibe-vpn` client binary. It does not
implement any protocol itself: it picks a client config, connects
(through the `vibe-vpn-client` systemd unit when that unit is
installed, otherwise by spawning `vibe-vpn client` with `pkexec`),
disconnects by asking the daemon over its ctl unix socket, polls the
same socket for live status, and can open an SSH session through
`vibe-vpn ssh` in a terminal window.

## Build

```bash
sudo apt install libgtk-4-dev   # or your distro's equivalent
make
sudo make install               # /usr/bin/vibe-vpn-ui + .desktop file
```

The binary looks for `vibe-vpn` next to itself first, then in `PATH`.

## Notes

- Connect needs elevation (TUN creation, routing). With the systemd
  unit installed (`make install` from the repository root puts
  `vibe-vpn-client.service` in place) the UI starts it via `pkexec
  systemctl`; without the unit it spawns the client directly with
  `pkexec` and appends its output to `<ctl>.log` next to the config's
  ctl socket.
- "Disable service" runs `pkexec systemctl disable --now
  vibe-vpn-client`. It leaves the unit file installed; remove it with
  your package manager or by deleting the unit file.
- Status comes from the ctl unix socket, so the config must set `ctl:`
  for the status display and Disconnect button to work.
