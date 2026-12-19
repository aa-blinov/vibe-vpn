//go:build !windows

package main

import (
	"os"
	"os/exec"
	"strings"
)

// dashboardServiceStateRaw reports the state of the shipped systemd unit when
// it is installed.
func dashboardServiceStateRaw() string {
	if _, err := os.Stat("/etc/systemd/system/vibe-vpn-client.service"); err != nil {
		if _, err := os.Stat("/usr/local/lib/systemd/system/vibe-vpn-client.service"); err != nil {
			if _, err := os.Stat("/usr/lib/systemd/system/vibe-vpn-client.service"); err != nil {
				return "service: not installed"
			}
		}
	}
	out, err := exec.Command("systemctl", "is-active", "vibe-vpn-client").Output() // #nosec G204 -- fixed binary and unit name
	state := strings.TrimSpace(string(out))
	if state != "" {
		return "service: " + state
	}
	if err != nil {
		return "service: inactive"
	}
	return "service: installed"
}
