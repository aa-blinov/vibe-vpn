package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/aa-blinov/vibe-vpn/internal/config"
	"github.com/aa-blinov/vibe-vpn/internal/crypto"
)

// runEnroll generates a new client keypair, registers its public key in the
// server's peer allowlist (in the given server.yaml, with a .bak backup),
// and writes a ready client configuration directory. This replaces the
// manual copy-the-key dance when adding a client to an existing server;
// restart the server (or send SIGHUP) afterwards to apply the new allowlist.
func runEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to server.yaml to register the client in")
	out := fs.String("out", "", "output directory for the new client config")
	serverAddr := fs.String("server", "", "server host:port as the client should dial it (e.g. vpn.example.com:443)")
	peer := fs.String("peer", "", "server peer directory (default: directory of -config)")
	rawServer := fs.String("raw-server", "", "obfs4-style TCP fallback server host:port")
	udpServer := fs.String("udp-server", "", "UDP fallback server host:port")
	_ = fs.Parse(args)
	if *cfgPath == "" || *out == "" || *serverAddr == "" {
		return fmt.Errorf("enroll: -config, -out and -server are all required")
	}
	peerDir := *peer
	if peerDir == "" {
		peerDir = filepath.Dir(*cfgPath)
	}
	path, pub, err := enrollClient(*cfgPath, *out, *serverAddr, peerDir, *rawServer, *udpServer)
	if err != nil {
		return err
	}
	fmt.Printf("enrolled client key %s\n", pub)
	fmt.Printf("client config: %s\n", path)
	fmt.Printf("restart the server (or send SIGHUP) to apply the new allowlist\n")
	return nil
}

// enrollClient performs the enrollment and returns the client.yaml path and
// the enrolled public key. Split out for testing.
func enrollClient(serverCfgPath, out, serverAddr, peerDir, rawServer, udpServer string) (string, string, error) {
	cfgFile, err := config.Load(serverCfgPath)
	if err != nil {
		return "", "", err
	}
	if cfgFile.Server == nil {
		return "", "", fmt.Errorf("enroll: %s has no server section", serverCfgPath)
	}
	kp, err := crypto.GenerateKeypair()
	if err != nil {
		return "", "", err
	}
	pub := crypto.EncodeKey(kp.Public)

	// Back up the server config before rewriting it.
	raw, err := os.ReadFile(serverCfgPath) // #nosec G304 -- operator's own config path
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(serverCfgPath+".bak", raw, 0o600); err != nil { // #nosec G703 -- operator's own server config path from -config
		return "", "", fmt.Errorf("enroll: backup: %w", err)
	}

	found := false
	for _, p := range cfgFile.Server.Peers {
		if p == pub {
			found = true
			break
		}
	}
	if !found {
		cfgFile.Server.Peers = append(cfgFile.Server.Peers, pub)
	}
	if err := writeYAML(serverCfgPath, map[string]interface{}{"server": cfgFile.Server}); err != nil {
		return "", "", fmt.Errorf("enroll: write server config: %w", err)
	}

	path, err := setupClientDir(out, serverAddr, peerDir, rawServer, udpServer, false, "/usr/local/bin/nfqws", kp)
	if err != nil {
		return "", "", err
	}
	return path, pub, nil
}
