//go:build !linux && !windows

package desync

import (
	"fmt"
	"runtime"
)

// Desync steers packets with nftables+NFQUEUE (Linux) or WinDivert
// (Windows); neither exists on other platforms.
func (m *Manager) platformSetup() error {
	return fmt.Errorf("desync: unsupported platform %s (linux/windows only)", runtime.GOOS)
}

func (m *Manager) platformTeardown() {}

func (m *Manager) platformArgs() ([]string, error) {
	return nil, fmt.Errorf("desync: unsupported platform %s (linux/windows only)", runtime.GOOS)
}
