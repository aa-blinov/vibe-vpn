//go:build windows

package main

import "strings"

// dashboardServiceStateRaw reports the state of the installed Windows service
// used by the desktop UI and `vibe-vpn service`.
func dashboardServiceStateRaw() string {
	out, err := scRun("query", "vibe-vpn")
	up := strings.ToUpper(out)
	if err != nil {
		if strings.Contains(up, "1060") || strings.Contains(strings.ToLower(out), "does not exist") {
			return "service: not installed"
		}
		return "service: unavailable"
	}
	switch {
	case strings.Contains(up, "RUNNING"):
		return "service: running"
	case strings.Contains(up, "STOPPED"):
		return "service: stopped"
	case strings.Contains(up, "STOP_PENDING"):
		return "service: stopping"
	case strings.Contains(up, "START_PENDING"):
		return "service: starting"
	default:
		return "service: installed"
	}
}
