package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/aa-blinov/vibe-vpn/internal/config"
	"github.com/aa-blinov/vibe-vpn/internal/crypto"
	"github.com/aa-blinov/vibe-vpn/internal/session"
	"github.com/aa-blinov/vibe-vpn/internal/transport/tlsx"
)

// Setup presets. Stealth keeps the anti-fingerprinting defaults (padding, decoy
// frames, jitter); game strips all added delay and picks UDP explicitly on the
// client. Unknown modes are rejected instead of silently falling back.
const (
	setupModeStealth = "stealth"
	setupModeGame    = "game"
)

func setupModeValue(mode []string) (string, error) {
	m := setupModeStealth
	if len(mode) > 0 && mode[0] != "" {
		m = mode[0]
	}
	switch m {
	case setupModeStealth, setupModeGame:
		return m, nil
	default:
		return "", fmt.Errorf("setup: unknown mode %q (use game|stealth)", m)
	}
}

// runSetup generates a complete working configuration directory for one role
// and prints the start command. The server setup runs first; its output
// directory (peer.txt, server.crt, server.pub) is the client's -peer input.
//
// Usage: vibe-vpn setup server|client [flags]
func runSetup(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("setup: usage: vibe-vpn setup server|client [flags]")
	}
	switch args[0] {
	case "server":
		return setupServerCmd(args[1:])
	case "client":
		return setupClientCmd(args[1:])
	default:
		return fmt.Errorf("setup: usage: vibe-vpn setup server|client [flags]")
	}
}

func setupServerCmd(args []string) error {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	out := fs.String("out", ".", "output directory")
	domain := fs.String("domain", "", "certificate name / SNI (DNS name or IP)")
	tlsListen := fs.String("tls-listen", "0.0.0.0:443", "TLS listen address")
	listen := fs.String("listen", "0.0.0.0:4433", "UDP listen (unused with TLS)")
	rawListen := fs.String("raw-listen", "", "also listen on this obfs4-style raw TCP port (e.g. 0.0.0.0:4444)")
	subnet := fs.String("subnet", config.DefaultSubnet, "tunnel subnet")
	iface := fs.String("interface", "vpn0", "server tun interface")
	mode := fs.String("mode", setupModeStealth, "preset: stealth (shaping camouflage) or game (low latency, no shaping)")
	_ = fs.Parse(args)

	path, err := setupServerDir(*out, *domain, *tlsListen, *listen, *rawListen, *subnet, *iface, *mode)
	if err != nil {
		return err
	}
	fmt.Printf("server setup wrote to %s\n", path)
	fmt.Printf("start: sudo ./bin/vibe-vpn server --config %s\n", path)
	fmt.Printf("copy the directory %s (peer.txt, server.crt, server.pub) to the client and use it as -peer\n",
		filepath.Dir(path))
	return nil
}

func setupClientCmd(args []string) error {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	out := fs.String("out", ".", "output directory")
	serverAddr := fs.String("server", "", "server host:port (TLS port)")
	peer := fs.String("peer", "", "peer directory copied from server setup")
	rawServer := fs.String("raw-server", "", "obfs4-style TCP fallback server host:port")
	udpServer := fs.String("udp-server", "", "UDP fallback server host:port (default: port from the peer directory, else the -server port)")
	desync := fs.Bool("desync", false, "enable nfqws desync")
	desyncBin := fs.String("nfqws", platformDefaultDesyncBinary(), "path to the zapret binary (nfqws on Linux, winws2 on Windows)")
	mode := fs.String("mode", setupModeStealth, "preset: stealth (shaping camouflage) or game (UDP, no shaping/delays)")
	_ = fs.Parse(args)

	path, err := setupClientDir(*out, *serverAddr, *peer, *rawServer, *udpServer, *desync, *desyncBin, nil, *mode)
	if err != nil {
		return err
	}
	fmt.Printf("client setup wrote to %s\n", path)
	fmt.Printf("start: sudo ./bin/vibe-vpn client --config %s\n", path)
	return nil
}

// setupServerDir generates server keys, a TLS certificate and server.yaml in
// out, and returns the path to server.yaml.
func setupServerDir(out, domain, tlsListen, listen, rawListen, subnet, iface string, mode ...string) (string, error) {
	if domain == "" {
		return "", fmt.Errorf("-domain is required (DNS name or IP of the server)")
	}
	modeVal, err := setupModeValue(mode)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		return "", err
	}
	kp, err := crypto.GenerateKeypair()
	if err != nil {
		return "", err
	}
	certPEM, keyPEM, err := tlsx.GenerateSelfSigned(domain, 825)
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(out)
	if err != nil {
		return "", err
	}
	// The UDP listener usually sits on a different port than TLS (4433 vs
	// 443), so tell the client where it is; otherwise its UDP fallback would
	// dial the TLS port over UDP and never connect.
	peerTxt := "domain=" + domain + "\npublic_key=" + crypto.EncodeKey(kp.Public) + "\n"
	if _, port, err := net.SplitHostPort(listen); err == nil && port != "" {
		peerTxt += "udp_port=" + port + "\n"
	}
	files := map[string]string{
		"server.key":     crypto.EncodeKey(kp.Private) + "\n",
		"server.pub":     crypto.EncodeKey(kp.Public) + "\n",
		"server.crt":     string(certPEM),
		"server.key.pem": string(keyPEM),
		"peer.txt":       peerTxt,
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(abs, name), []byte(data), 0o600); err != nil {
			return "", err
		}
	}
	shp := config.Shaping{}
	if modeVal == setupModeStealth {
		shp = config.Shaping{Padding: "bucket", Bucket: 128, DecoyIntervalS: 2}
	}
	srv := &config.Server{
		Listen:            listen,
		PrivateKey:        crypto.EncodeKey(kp.Private),
		Interface:         iface,
		Subnet:            subnet,
		Subnet6:           config.DefaultSubnet6,
		DNS:               "1.1.1.1:53",
		OutboundInterface: "eth0",
		NAT:               true,
		MTU:               config.DefaultMTU,
		Keepalive:         10, // fresh NAT state and fewer DPI idle-cuts than the 20s default
		SessionTimeout:    config.DefaultSessionTimeout,
		MaxSessions:       session.DefaultMaxSessions,
		// Stealth: pad server->client bulk to fixed buckets and emit decoy
		// frames when idle. Game: no added delay or shaping at all.
		Shaping: shp,
		Ctl:     filepath.Join(abs, "server.sock"),
		TLS: &config.ServerTLS{
			Listen: tlsListen,
			Cert:   filepath.Join(abs, "server.crt"),
			Key:    filepath.Join(abs, "server.key.pem"),
		},
	}
	if rawListen != "" {
		srv.Raw = &config.ServerRaw{Listen: rawListen}
	}
	path := filepath.Join(abs, "server.yaml")
	if err := writeYAML(path, map[string]interface{}{"server": srv}); err != nil {
		return "", err
	}
	return path, nil
}

// setupClientDir generates client keys and client.yaml in out from the peer
// directory produced by the server setup, and returns the path to client.yaml.
// A non-nil kp is used as-is (enroll generates the keypair first so it can
// register the public key on the server); nil generates a fresh one.
func setupClientDir(out, serverAddr, peer, rawServer, udpServer string, desync bool, nfqws string, kp *crypto.Keypair, mode ...string) (string, error) {
	if serverAddr == "" {
		return "", fmt.Errorf("-server is required (host:port)")
	}
	if peer == "" {
		return "", fmt.Errorf("-peer is required (the server setup directory)")
	}
	modeVal, err := setupModeValue(mode)
	if err != nil {
		return "", err
	}
	domain, pubKey, udpPort, err := readPeer(peer)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		return "", err
	}
	if kp == nil {
		kp, err = crypto.GenerateKeypair()
		if err != nil {
			return "", err
		}
	}
	abs, err := filepath.Abs(out)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(abs, "client.key"), []byte(crypto.EncodeKey(kp.Private)+"\n"), 0o600); err != nil {
		return "", err
	}
	cli := &config.Client{
		Server:            serverAddr,
		PrivateKey:        crypto.EncodeKey(kp.Private),
		ServerPublicKey:   pubKey,
		MTU:               config.DefaultMTU,
		Keepalive:         10, // fresh NAT state and fewer DPI idle-cuts than the 20s default
		SessionTimeout:    config.DefaultSessionTimeout,
		SetupRouting:      true,
		SetupDNS:          true,
		KillSwitch:        true,
		RekeyAfterPackets: 1 << 28,
		RekeyAfterSeconds: 180, // fresh keys for DPI, without rekeying every 2 minutes
		// Stealth: HTTPS-shaped packet sizes, cover traffic while idle and
		// light timing jitter. Game: explicit UDP, no padding/jitter/decoys.
		Shaping: config.Shaping{Padding: "web", DecoyIntervalS: 2, JitterMaxMs: 20},
		Ctl:     filepath.Join(abs, "client.sock"),
		TLS: &config.ClientTLS{
			ServerName: domain,
			CA:         filepath.Join(peer, "server.crt"),
		},
	}
	if modeVal == setupModeGame {
		cli.Shaping = config.Shaping{}
		cli.Transport = "udp"
	}
	if rawServer != "" {
		cli.RawServer = rawServer
	}
	// UDP fallback endpoint: explicit flag wins, otherwise reuse the server
	// host with the UDP port advertised in the peer directory.
	if udpServer != "" {
		cli.UDPServer = udpServer
	} else if udpPort != "" {
		if host, _, err := net.SplitHostPort(serverAddr); err == nil && host != "" {
			cli.UDPServer = net.JoinHostPort(host, udpPort)
		}
	}
	if desync {
		cli.Desync = generatedDesync(runtime.GOOS, nfqws)
	}
	path := filepath.Join(abs, "client.yaml")
	if err := writeYAML(path, map[string]interface{}{"client": cli}); err != nil {
		return "", err
	}
	return path, nil
}

func readPeer(dir string) (domain, pubKey, udpPort string, err error) {
	raw, err := os.ReadFile(filepath.Join(dir, "peer.txt")) // #nosec G304 -- operator-supplied peer directory
	if err != nil {
		return "", "", "", fmt.Errorf("peer: %w", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "domain="):
			domain = strings.TrimPrefix(line, "domain=")
		case strings.HasPrefix(line, "public_key="):
			pubKey = strings.TrimPrefix(line, "public_key=")
		case strings.HasPrefix(line, "udp_port="):
			udpPort = strings.TrimPrefix(line, "udp_port=")
		}
	}
	if domain == "" || pubKey == "" {
		return "", "", "", fmt.Errorf("peer: peer.txt is incomplete")
	}
	return domain, pubKey, udpPort, nil
}

// platformDefaultDesyncBinary picks the zapret binary name for the host
// platform: zapret1 nfqws on Linux, zapret2 winws2 on Windows (the
// Windows distribution has no nfqws; its successor drives desync
// through WinDivert).
func platformDefaultDesyncBinary() string {
	return platformDefaultDesyncBinaryFor(runtime.GOOS)
}

func platformDefaultDesyncBinaryFor(goos string) string {
	if goos == "windows" {
		return "winws2.exe"
	}
	return "/usr/local/bin/nfqws"
}

// defaultLuaDir guesses where the zapret2 lua files live relative to
// the binary: distributions ship them in a lua/ directory next to the
// binary, or next to the bin/ directory that holds it (the
// zapret-discord-youtube layout). The operator can always override
// lua_dir in the generated config.
func defaultLuaDir(bin string) string {
	dir := filepath.Dir(bin)
	if filepath.Base(dir) == "bin" {
		return filepath.Join(filepath.Dir(dir), "lua")
	}
	return filepath.Join(dir, "lua")
}

// generatedDesync builds the desync section for a fresh client config.
// Windows gets a zapret2 multisplit preset (no blob patterns, so it
// works with a lua dir that only has the library files); Linux keeps
// the legacy zapret1 split2 defaults existing installs use.
func generatedDesync(goos, nfqws string) *config.Desync {
	if goos == "windows" {
		return &config.Desync{
			Enabled:  true,
			NFQWS:    nfqws,
			Strategy: "multisplit:pos=1",
			LuaDir:   defaultLuaDir(nfqws),
		}
	}
	return &config.Desync{Enabled: true, NFQWS: nfqws, DPIDesync: "split2", SplitPos: "2"}
}

func writeYAML(path string, v interface{}) error {
	data, err := yaml.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}
