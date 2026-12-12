package main

import (
	"path/filepath"
	"testing"

	"github.com/aa-blinov/vibe-vpn/internal/config"
)

// TestSetupGeneratesReachablePair generates a server dir and a client dir the
// way an operator would, then checks the pair agrees on where UDP lives:
// the generated server listens for UDP on :4433 while TLS is on :443, so the
// generated client must carry udp_server pointing at the UDP port — otherwise
// its UDP fallback would dial the TLS port over UDP and never connect.
// No TUN device, no routes and no sockets are touched.
func TestSetupGeneratesReachablePair(t *testing.T) {
	srvDir := filepath.Join(t.TempDir(), "srv")
	cliDir := filepath.Join(t.TempDir(), "cli")

	srvCfgPath, err := setupServerDir(srvDir, "vpn.example.com", "0.0.0.0:443", "0.0.0.0:4433", "", "10.77.0.0/24", "vpn0")
	if err != nil {
		t.Fatal(err)
	}
	cliCfgPath, err := setupClientDir(cliDir, "203.0.113.1:443", srvDir, "", "", false, "", nil)
	if err != nil {
		t.Fatal(err)
	}

	srvCfg, err := config.Load(srvCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if srvCfg.Server == nil {
		t.Fatal("generated server config has no server section")
	}
	if err := srvCfg.Server.Validate(); err != nil {
		t.Fatalf("generated server config invalid: %v", err)
	}
	if got := servedTransports(srvCfg.Server); !got["udp"] || !got["tls"] {
		t.Fatalf("generated server should serve UDP+TLS, got %v", got)
	}

	cliCfg, err := config.Load(cliCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cliCfg.Client == nil {
		t.Fatal("generated client config has no client section")
	}
	if err := cliCfg.Client.Validate(); err != nil {
		t.Fatalf("generated client config invalid: %v", err)
	}
	if cliCfg.Client.UDPServer != "203.0.113.1:4433" {
		t.Fatalf("generated client udp_server = %q, want 203.0.113.1:4433", cliCfg.Client.UDPServer)
	}
	planEq(t, cliCfg.Client, []string{"tls", "udp"})
}
