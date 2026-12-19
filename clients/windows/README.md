# vibe-vpn-ui (Windows)

A small WPF front-end for `vibe-vpn.exe`. It does not implement any
protocol itself: it picks a client config, connects through the
Windows service (`vibe-vpn service install`, see below), disconnects by
asking the running client over its ctl unix socket, polls that socket
for live status (packets, bytes, RTT, handshakes), and can open an SSH
session through `vibe-vpn ssh` in a new console window.

## Build

Requires the .NET 7 SDK (or newer net*-windows targeting pack):

```powershell
dotnet build clients\windows -c Release
```

Put `vibe-vpn-ui.exe` next to `vibe-vpn.exe` and `wintun.dll` (the UI
looks for `vibe-vpn.exe` beside itself first, then in `PATH`, and finds
`client\client.yaml` next to itself by default). A framework-dependent
publish also works:

```powershell
dotnet publish clients\windows -c Release -r win-x64 --self-contained false
```

## Connect flow

**Connect** runs `vibe-vpn.exe service install -config <cfg>` elevated
(UAC prompt), which creates or updates the auto-start `vibe-vpn`
LocalSystem service and starts it — no elevated console stays open.
The install is idempotent: pressing Connect again just restarts against
the current config. **Disconnect** sends `stop` over the ctl socket.
**Uninstall service** removes the service via
`vibe-vpn.exe service uninstall` (elevated).

The status dot and counters come from the client's ctl unix socket, so
the config must set `ctl:` for them to work.

## SSH

The SSH row runs `vibe-vpn.exe ssh -config <cfg> -- <target>` in a new
console window: the tunnel is ensured (it already is, if you connected
through the UI) and the system OpenSSH client takes over from there.
