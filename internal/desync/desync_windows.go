//go:build windows

package desync

// On Windows the zapret binary (winws/winws2) steers packets itself via
// the WinDivert driver: --wf-tcp-out selects the tunnel's outbound TCP
// flow, no nftables queue exists to manage. Setup is therefore a no-op
// and teardown only needs to stop the process (Manager.Stop does).
func (m *Manager) platformSetup() error { return nil }

func (m *Manager) platformTeardown() {}

func (m *Manager) platformArgs() ([]string, error) {
	if m.cfg.Strategy != "" {
		return buildZapret2WindowsArgs(m.dport, m.cfg.LuaDir, m.cfg.Strategy, hasBlobs(m.cfg.LuaDir)), nil
	}
	return buildLegacyWindowsArgs(m.dport, m.cfg.DPIDesync, m.cfg.SplitPos, m.cfg.Fooling), nil
}
