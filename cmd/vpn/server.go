package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/aa-blinov/vibe-vpn/internal/config"
	"github.com/aa-blinov/vibe-vpn/internal/crypto"
	"github.com/aa-blinov/vibe-vpn/internal/ctl"
	"github.com/aa-blinov/vibe-vpn/internal/dnsproxy"
	"github.com/aa-blinov/vibe-vpn/internal/framing"
	"github.com/aa-blinov/vibe-vpn/internal/history"
	"github.com/aa-blinov/vibe-vpn/internal/metrics"
	"github.com/aa-blinov/vibe-vpn/internal/pcap"
	"github.com/aa-blinov/vibe-vpn/internal/routing"
	"github.com/aa-blinov/vibe-vpn/internal/session"
	"github.com/aa-blinov/vibe-vpn/internal/transport"
	"github.com/aa-blinov/vibe-vpn/internal/transport/rawtcp"
	"github.com/aa-blinov/vibe-vpn/internal/transport/tlsx"
	"github.com/aa-blinov/vibe-vpn/internal/transport/udp"
	"github.com/aa-blinov/vibe-vpn/internal/tun"
)

func runServer(args []string) error {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to server YAML configuration")
	statsInterval := fs.Int("stats-interval", 0, "override statistics logging interval (seconds)")
	debug := fs.Bool("debug", false, "force debug capture on")
	noNAT := fs.Bool("no-nat", false, "skip automatic nftables NAT setup")
	sDomain := fs.String("domain", "", "auto-setup: certificate name / SNI")
	sTLSListen := fs.String("tls-listen", "0.0.0.0:443", "auto-setup: TLS listen address")
	sListen := fs.String("listen", "0.0.0.0:4433", "auto-setup: UDP listen (unused with TLS)")
	sRawListen := fs.String("raw-listen", "", "auto-setup: also listen on this obfs4-style raw TCP port")
	sSubnet := fs.String("subnet", config.DefaultSubnet, "auto-setup: tunnel subnet")
	sIface := fs.String("interface", "vpn0", "auto-setup: server tun interface")
	sMode := fs.String("mode", setupModeStealth, "auto-setup: preset stealth|game")
	sOut := fs.String("out", "./vibe-vpn-server", "auto-setup: output directory")
	_ = fs.Parse(args)

	if *cfgPath == "" {
		// One-command mode: generate everything, then run.
		generated, err := setupServerDir(*sOut, *sDomain, *sTLSListen, *sListen, *sRawListen, *sSubnet, *sIface, *sMode)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "generated config %s\n", generated)
		*cfgPath = generated
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	sc := cfg.Server
	if sc == nil {
		return fmt.Errorf("config file has no server section")
	}
	if err := sc.Validate(); err != nil {
		return err
	}
	if *statsInterval > 0 {
		sc.StatsInterval = *statsInterval
	}

	logger := log.New(os.Stderr, "vibe-vpn-server ", log.LstdFlags)
	priv, err := loadPrivateKey(sc.PrivateKey, sc.PrivateKeyEncrypted)
	if err != nil {
		return fmt.Errorf("private key: %w", err)
	}
	kp, err := crypto.KeypairFromPrivate(priv)
	if err != nil {
		return err
	}

	subnet, err := parseCIDR(sc.Subnet)
	if err != nil {
		return err
	}
	var subnet6 *net.IPNet
	if sc.Subnet6 != "" {
		subnet6, err = parseCIDR(sc.Subnet6)
		if err != nil {
			return fmt.Errorf("subnet6: %w", err)
		}
	}
	peers, err := parsePeers(sc.Peers)
	if err != nil {
		return err
	}
	if len(peers) == 0 {
		logger.Printf("warning: peers allowlist is empty; any client with a valid Noise static key may connect (run vibe-vpn enroll or set peers: to restrict)")
	}

	// Data plane: open the server TUN and configure the gateway address.
	iface, err := tun.Open(sc.Interface, sc.MTU)
	if err != nil {
		return err
	}
	defer iface.Close()
	logger.Printf("tun interface %s ready (mtu %d)", iface.Name(), sc.MTU)

	if err := routing.EnableIPForward(); err != nil {
		logger.Printf("warning: enable ip_forward: %v", err)
	}
	if subnet6 != nil {
		if err := routing.EnableIPForward6(); err != nil {
			logger.Printf("warning: enable ipv6 forwarding: %v", err)
		}
	}
	ones, _ := subnet.Mask.Size()
	gw := gatewayIP(subnet)
	if err := routing.SetupServerTUN(iface.Name(), gw, ones, sc.MTU); err != nil {
		logger.Printf("warning: server tun setup: %v (run the ip commands manually, see README)", err)
	}
	if subnet6 != nil {
		gw6 := gatewayIP6(subnet6)
		ones6, _ := subnet6.Mask.Size()
		if err := routing.SetupServerTUN6(iface.Name(), gw6, ones6); err != nil {
			logger.Printf("warning: server tun IPv6 setup: %v (run the ip -6 commands manually, see README)", err)
		} else {
			logger.Printf("IPv6 tunnel gateway %s/%d on %s", gw6, ones6, iface.Name())
		}
	}
	if sc.NAT && !*noNAT {
		if err := routing.SetupServerNAT(subnet.String(), sc.Subnet6, sc.OutboundInterface, sc.Interface); err != nil {
			logger.Printf("warning: NAT setup: %v (run the nftables commands manually, see README)", err)
		} else {
			logger.Printf("nftables masquerade installed for %s via %s", subnet, sc.OutboundInterface)
		}
	}

	mgr, err := session.NewManager(session.ServerConfig{
		Keypair:              kp,
		Subnet:               subnet,
		Subnet6:              subnet6,
		MTU:                  sc.MTU,
		Keepalive:            time.Duration(sc.Keepalive) * time.Second,
		SessionTimeout:       time.Duration(sc.SessionTimeout) * time.Second,
		HandshakeTimeout:     time.Duration(config.DefaultHandshakeTimeout) * time.Second,
		Peers:                peers,
		MaxSessions:          sc.MaxSessions,
		MaxPendingHandshakes: sc.MaxPendingHandshakes,
		Shaping:              shaping(sc.Shaping),
		Log:                  logger,
	})
	if err != nil {
		return err
	}
	mgr.SetTUN(iface)

	// Optional DNS forwarder on the tunnel gateway: clients resolving via
	// the gateway get answers from the configured upstream, through us.
	if sc.DNS != "" {
		dnsAddr := net.JoinHostPort(gw.String(), "53")
		dnsSrv, err := dnsproxy.Listen(dnsAddr, sc.DNS)
		if err != nil {
			logger.Printf("warning: DNS proxy on %s: %v (clients keep their own resolver)", dnsAddr, err)
		} else {
			defer dnsSrv.Close()
			logger.Printf("DNS proxy on %s forwarding to %s", dnsSrv.Addr(), sc.DNS)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Status snapshot used by the control socket and the history recorder.
	serverStatus := func() string {
		st := mgr.Stats()
		txp, txb, rxp, rxb := mgr.Traffic()
		return fmt.Sprintf("sessions=%d pending=%d handshakes=%d dropped=%d tx=%d/%d rx=%d/%d",
			st.Sessions.Load(), mgr.Pending(), st.Handshakes.Load(), st.Dropped.Load(), txp, txb, rxp, rxb)
	}

	// Optional control socket for `vibe-vpn status`.
	var ctlSrv *ctl.Server
	if sc.Ctl != "" {
		extra := func(req string) (string, bool) {
			if req != "sessions" {
				return "", false
			}
			// #nosec G117 -- client_key is the client's public static key, not a secret.
			b, err := json.Marshal(mgr.Sessions())
			if err != nil {
				return "[]\n", true
			}
			return string(b) + "\n", true
		}
		ctlSrv, err = ctl.ServeCommands(sc.Ctl, serverStatus, stop, extra)
		if err != nil {
			return err
		}
		defer ctlSrv.Close()
		logger.Printf("control socket on %s", sc.Ctl)
	}
	// Persist status snapshots for the dashboard history even when the
	// dashboard is closed.
	if absCfg, err := filepath.Abs(*cfgPath); err == nil {
		rec := history.NewRecorder(history.PathForConfig(absCfg), "server", serverStatus, logger.Printf)
		go rec.Run(ctx)
	}

	// Optional Prometheus metrics endpoint on a loopback address.
	var metricsSrv *metrics.Server
	if sc.Metrics != "" {
		metricsSrv, err = metrics.Serve(sc.Metrics, func() map[string]float64 {
			st := mgr.Stats()
			txp, txb, rxp, rxb := mgr.Traffic()
			return map[string]float64{
				"vibe_sessions":           float64(st.Sessions.Load()),
				"vibe_pending_handshakes": float64(mgr.Pending()),
				"vibe_handshakes_total":   float64(st.Handshakes.Load()),
				"vibe_dropped_total":      float64(st.Dropped.Load()),
				"vibe_tx_packets":         float64(txp),
				"vibe_tx_bytes":           float64(txb),
				"vibe_rx_packets":         float64(rxp),
				"vibe_rx_bytes":           float64(rxb),
			}
		})
		if err != nil {
			return err
		}
		defer metricsSrv.Close()
		logger.Printf("metrics on http://%s/metrics", metricsSrv.Addr())
	}

	var pcapWriter *pcap.Writer
	if *debug || sc.Debug != "" {
		path := sc.Debug
		if path == "" {
			path = "/tmp/vibe-vpn-server"
		}
		pcapWriter, err = pcap.Open(path + ".pcap")
		if err != nil {
			return fmt.Errorf("debug capture: %w", err)
		}
		mgr.SetDebugPcap(pcapWriter)
		defer pcapWriter.Close()
		logger.Printf("debug capture enabled: %s.pcap", path)
	}

	// SIGHUP reloads the config and applies the peer allowlist at runtime.
	hup := reloadSignals()
	go func() {
		for range hup {
			reloaded, err := config.Load(*cfgPath)
			if err != nil {
				logger.Printf("config reload failed: %v", err)
				continue
			}
			if reloaded.Server == nil {
				logger.Printf("config reload: no server section")
				continue
			}
			np, err := parsePeers(reloaded.Server.Peers)
			if err != nil {
				logger.Printf("config reload: %v", err)
				continue
			}
			mgr.SetPeers(np)
			logger.Printf("config reloaded (%d peers)", len(np))
		}
	}()

	// Control plane: bind every configured transport concurrently. The server
	// can serve UDP, TLS and raw TCP on different ports at the same time, so
	// clients can fall back between transports (see client `raw_server`).
	shp := shaping(sc.Shaping)
	onConn := func(t transport.Transport) bool {
		return mgr.HandleTransport(framing.Jitter(t, shp.Jitter))
	}
	var listeners []io.Closer
	closeAll := func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}
	defer closeAll()

	served := servedTransports(sc)
	serveUDP := served["udp"]
	serveTLS := served["tls"]
	serveRaw := served["raw"]
	if serveUDP {
		us, err := udp.Listen(sc.Listen)
		if err != nil {
			return err
		}
		listeners = append(listeners, us)
		us.SetOnFirstDatagram(func(remote netip.AddrPort, data []byte, reply func([]byte) error) bool {
			return mgr.AdmitFirstDatagram(net.ParseIP(remote.Addr().String()), data, reply)
		})
		us.SetOnNewPeer(func(_ netip.AddrPort, t transport.Transport) bool {
			return onConn(t)
		})
		logger.Printf("udp listening on %s (subnet %s)", sc.Listen, subnet)
	}
	if serveTLS {
		ts, err := tlsx.Listen(sc.TLS.Listen, sc.TLS.Cert, sc.TLS.Key)
		if err != nil {
			return err
		}
		listeners = append(listeners, ts)
		ts.SetOnConn(onConn)
		if sc.TLS.FakeRoot != "" {
			ts.SetFakeRoot(sc.TLS.FakeRoot)
			logger.Printf("tls probe site served from %s", sc.TLS.FakeRoot)
		}
		logger.Printf("tls listening on %s (subnet %s)", sc.TLS.Listen, subnet)
	}
	if serveRaw {
		rs, err := rawtcp.Listen(sc.Raw.Listen)
		if err != nil {
			return err
		}
		listeners = append(listeners, rs)
		rs.SetOnConn(onConn)
		logger.Printf("raw listening on %s (subnet %s)", sc.Raw.Listen, subnet)
	}
	if len(listeners) == 0 {
		return fmt.Errorf("server: no transport configured (set listen, tls or raw)")
	}

	// SIGUSR1 dumps current statistics on demand.
	usr1 := statsSignals()
	go func() {
		for range usr1 {
			st := mgr.Stats()
			logger.Printf("stats: sessions=%d handshakes=%d dropped=%d",
				st.Sessions.Load(), st.Handshakes.Load(), st.Dropped.Load())
		}
	}()

	go mgr.TunLoop(ctx)

	// Statistics reporter.
	if sc.StatsInterval > 0 {
		go func() {
			t := time.NewTicker(time.Duration(sc.StatsInterval) * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					st := mgr.Stats()
					logger.Printf("sessions=%d handshakes=%d dropped=%d",
						st.Sessions.Load(), st.Handshakes.Load(), st.Dropped.Load())
				}
			}
		}()
	}

	<-ctx.Done()
	logger.Printf("shutting down")
	return nil
}

// servedTransports lists the listeners a server config enables. An explicit
// transport selects exactly that listener; an empty selector serves every
// configured listener at once (the generated setup). Pure, for testing.
func servedTransports(sc *config.Server) map[string]bool {
	sel := sc.Transport
	return map[string]bool{
		"udp": (sel == "" || sel == "udp") && sc.Listen != "",
		"tls": (sel == "" || sel == "tls") && sc.TLS != nil,
		"raw": (sel == "" || sel == "raw") && sc.Raw != nil,
	}
}

func parseCIDR(s string) (*net.IPNet, error) {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		return nil, fmt.Errorf("subnet %q: %w", s, err)
	}
	return n, nil
}

// parsePeers converts a config peer list into the allowlist map.
func parsePeers(list []string) (map[string][]byte, error) {
	peers := make(map[string][]byte)
	for _, p := range list {
		key, err := crypto.DecodeKey(p)
		if err != nil {
			return nil, fmt.Errorf("peers: %w", err)
		}
		peers[crypto.EncodeKey(key)] = key
	}
	return peers, nil
}

func gatewayIP(n *net.IPNet) net.IP {
	ip := n.IP.To4()
	g := make(net.IP, 4)
	copy(g, ip)
	g[3]++
	return g
}

// gatewayIP6 returns the first host address of an IPv6 subnet (network+1),
// matching session.ipPool6's gateway convention.
func gatewayIP6(n *net.IPNet) net.IP {
	g := append(net.IP(nil), n.IP.To16()...)
	g[15]++
	return g
}
