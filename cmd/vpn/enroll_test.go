package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aa-blinov/vibe-vpn/internal/config"
	"github.com/aa-blinov/vibe-vpn/internal/crypto"
)

// TestEnrollRegistersClient verifies enroll: a fresh keypair is generated,
// its public key lands in the server allowlist (with a backup of the old
// config), and the written client config carries the matching private key.
func TestEnrollRegistersClient(t *testing.T) {
	srvDir := filepath.Join(t.TempDir(), "srv")
	srvCfgPath, err := setupServerDir(srvDir, "vpn.example.com", "0.0.0.0:443", "0.0.0.0:4433", "", "10.77.0.0/16", "vpn0")
	if err != nil {
		t.Fatal(err)
	}
	cliDir := filepath.Join(t.TempDir(), "cli")
	cliPath, pub, err := enrollClient(srvCfgPath, cliDir, "203.0.113.5:443", srvDir, "", "")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(srvCfgPath + ".bak"); err != nil {
		t.Fatalf("backup not created: %v", err)
	}
	srvCfg, err := config.Load(srvCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range srvCfg.Server.Peers {
		if p == pub {
			found = true
		}
	}
	if !found {
		t.Fatalf("enrolled key %s not in server peers %v", pub, srvCfg.Server.Peers)
	}

	cliCfg, err := config.Load(cliPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := cliCfg.Client.Validate(); err != nil {
		t.Fatalf("enrolled client config invalid: %v", err)
	}
	priv, err := crypto.DecodeKey(cliCfg.Client.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := crypto.KeypairFromPrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	if got := crypto.EncodeKey(kp.Public); got != pub || !strings.Contains(pub, "") {
		t.Fatalf("client keypair pub = %s, enrolled = %s", got, pub)
	}
}
