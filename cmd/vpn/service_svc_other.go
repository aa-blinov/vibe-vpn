//go:build !windows

package main

// runAsService is a no-op off Windows: there is no SCM to answer to,
// and Linux services are driven by systemd units (deploy/).
func runAsService() bool { return false }
