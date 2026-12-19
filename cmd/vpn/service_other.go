//go:build !windows

package main

import "fmt"

// The service verb wraps sc.exe, which exists only on Windows. Linux
// installs ship systemd units (deploy/) instead; saying so here beats
// a confusing exec failure.
func platformServicePrecheck(exe string) error {
	return fmt.Errorf("service: supported on Windows only (on Linux use the shipped systemd units in deploy/)")
}

func platformServiceInstall(name, binPath string) error {
	return fmt.Errorf("service: supported on Windows only (on Linux use the shipped systemd units in deploy/)")
}

func platformServiceStart(name string) error {
	return fmt.Errorf("service: supported on Windows only (on Linux use the shipped systemd units in deploy/)")
}

func platformServiceUninstall(name string) error {
	return fmt.Errorf("service: supported on Windows only (on Linux use the shipped systemd units in deploy/)")
}

func platformServiceStatus(name string) error {
	return fmt.Errorf("service: supported on Windows only (on Linux use the shipped systemd units in deploy/)")
}
