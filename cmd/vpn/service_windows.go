//go:build windows

package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// platformServicePrecheck verifies the runtime files the service needs
// next to the binary. wintun.dll is the one operators most often lose
// when copying vibe-vpn.exe alone; failing here with its exact expected
// path beats a service that starts and immediately exits.
func platformServicePrecheck(exe string) error {
	dll := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if _, err := os.Stat(dll); err != nil {
		return fmt.Errorf("service install: wintun.dll not found next to the binary (expected %s); copy it beside vibe-vpn.exe first", dll)
	}
	return nil
}

func scRun(args ...string) (string, error) {
	cmd := exec.Command("sc.exe", args...) // #nosec G702 G204 -- fixed sc.exe binary; caller validates the service name and quotes paths
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return strings.TrimSpace(out.String()), err
}

func platformServiceInstall(name, binPath string) error {
	out, err := scRun("create", name, "binPath=", binPath, "start=", "auto", "DisplayName=", "vibe-vpn client")
	if err != nil && looksLikeServiceExists(out) {
		// Already installed (maybe from an older binary location or
		// config): repoint it instead of failing, so repeat installs
		// — including a UI Connect button — are safe to press twice.
		out, err = scRun("config", name, "binPath=", binPath, "start=", "auto")
		if err != nil {
			return fmt.Errorf("sc config (service exists but could not be updated): %w: %s", err, out)
		}
	} else if err != nil {
		return fmt.Errorf("sc create: %w: %s", err, out)
	}
	if out, err := scRun("description", name, "vibe-vpn client (Wintun tunnel, runs the client config given at install time)"); err != nil {
		return fmt.Errorf("sc description: %w: %s", err, out)
	}
	// Restart on failure like the systemd units do: the client already
	// reconnects internally, this only covers process-level death.
	if out, err := scRun("failure", name, "reset=", "86400", "actions=", "restart/5000/restart/5000/restart/5000"); err != nil {
		return fmt.Errorf("sc failure: %w: %s", err, out)
	}
	return nil
}

func platformServiceStart(name string) error {
	out, err := scRun("start", name)
	if err != nil {
		return fmt.Errorf("sc start: %w: %s", err, out)
	}
	return nil
}

func platformServiceUninstall(name string) error {
	// Stop first; a running service cannot be deleted. Both are
	// best-effort: uninstalling an already-stopped or absent service
	// should still report what happened rather than fail obscurely.
	out, err := scRun("stop", name)
	fmt.Printf("sc stop %s: %s\n", name, firstLine(out, err))
	out, err = scRun("delete", name)
	if err != nil {
		return fmt.Errorf("sc delete: %w: %s", err, out)
	}
	fmt.Printf("service %q deleted\n", name)
	return nil
}

func platformServiceStatus(name string) error {
	out, err := scRun("query", name)
	if out != "" {
		fmt.Println(out)
	}
	if err != nil {
		return fmt.Errorf("sc query: %w", err)
	}
	return nil
}

func firstLine(s string, err error) string {
	if s != "" {
		return strings.SplitN(s, "\n", 2)[0]
	}
	if err != nil {
		return err.Error()
	}
	return "ok"
}
