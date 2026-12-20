package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"crypto/x509"

	"github.com/aa-blinov/vibe-vpn/internal/config"
	"github.com/aa-blinov/vibe-vpn/internal/crypto"
	"github.com/aa-blinov/vibe-vpn/internal/ctl"
	"github.com/aa-blinov/vibe-vpn/internal/desync"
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

func runClient(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runClientCtx(ctx, args)
}

// runClientCtx is runClient with the shutdown context supplied by the
// caller: signals on a console, the SCM stop request under the Windows
// service (service_svc_windows.go). Cancelling the context — or the
// ctl "stop" request, which cancels the child context below — runs the
// same graceful teardown either way.
func runClientCtx(parentCtx context.Context, args []string) error {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to client YAML configuration")
	statsInterval := fs.Int("stats-interval", 0, "override statistics logging interval (seconds)")
	debug := fs.Bool("debug", false, "force debug capture on")
	noRouting := fs.Bool("no-routing", false, "skip automatic host routing setup")
	cServer := fs.String("server", "", "auto-setup: server host:port (TLS port)")
	cPeer := fs.String("peer", "", "auto-setup: peer directory from server setup")
	cRawServer := fs.String("raw-server", "", "auto-setup: obfs4-style TCP fallback server host:port")
	cUDPServer := fs.String("udp-server", "", "auto-setup: UDP fallback server host:port (default: port from the peer directory)")
	cDesync := fs.Bool("desync", false, "auto-setup: enable nfqws desync")
	cNfqws := fs.String("nfqws", platformDefaultDesyncBinary(), "auto-setup: path to the zapret binary")
	cMode := fs.String("mode", setupModeStealth, "auto-setup: preset stealth|game")
	cOut := fs.String("out", "./vibe-vpn-client", "auto-setup: output directory")
	_ = fs.Parse(args)

	if *cfgPath == "" {
		// One-command mode: generate everything, then run.
		generated, err := setupClientDir(*cOut, *cServer, *cPeer, *cRawServer, *cUDPServer, *cDesync, *cNfqws, nil, *cMode)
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
	cc := cfg.Client
	if cc == nil {
		return fmt.Errorf("config file has no client section")
	}
	if err := cc.Validate(); err != nil {
		return err
	}
	if *statsInterval > 0 {
		cc.StatsInterval = *statsInterval
	}

	logger := log.New(os.Stderr, "vibe-vpn-client ", log.LstdFlags)
	priv, err := loadPrivateKey(cc.PrivateKey, cc.PrivateKeyEncrypted)
	if err != nil {
		return fmt.Errorf("private key: %w", err)
	}
	kp, err := crypto.KeypairFromPrivate(priv)
	if err != nil {
		return err
	}
	serverPub, err := crypto.DecodeKey(cc.ServerPublicKey)
	if err != nil {
		return fmt.Errorf("server_public_key: %w", err)
	}

	// Optional DPI desync of the tunnel's own TCP flow (nfqws/zapret).
	var desyncMgr *desync.Manager
	if cc.Desync != nil && cc.Desync.Enabled {
		_, dport, err := net.SplitHostPort(cc.Server)
		if err != nil {
			return fmt.Errorf("server address: %w", err)
		}
		dportN, err := strconv.Atoi(dport)
		if err != nil {
			return fmt.Errorf("server port: %w", err)
		}
		dcfg := desync.Config{
			Enabled:   true,
			NFQWS:     cc.Desync.NFQWS,
			Queue:     cc.Desync.Queue,
			DPIDesync: cc.Desync.DPIDesync,
			SplitPos:  cc.Desync.SplitPos,
			Fooling:   cc.Desync.Fooling,
			Strategy:  cc.Desync.Strategy,
			LuaDir:    cc.Desync.LuaDir,
		}
		dm, err := desync.Start(dcfg, dportN, os.Stderr)
		if err != nil {
			logger.Printf("warning: DPI desync disabled: %v", err)
		} else {
			logger.Printf("DPI desync active for tcp/%d via %s (mode %s)", dportN, cc.Desync.NFQWS, dcfg.ModeLabel())
			desyncMgr = dm
		}
	}

	var clientIP net.IP
	if cc.ClientIP != "" {
		clientIP = net.ParseIP(cc.ClientIP)
		if clientIP == nil || clientIP.To4() == nil {
			return fmt.Errorf("client_ip %q is not a valid IPv4 address", cc.ClientIP)
		}
	}

	// Data plane: open the client TUN (address and routes are configured after
	// the server assigns us an IP during the handshake).
	iface, err := tun.Open("vibe%d", cc.MTU)
	if err != nil {
		return err
	}
	defer iface.Close()
	// Explicitly drop any tunnel default route before the adapter closes so
	// the physical default route is back in charge the moment the client
	// stops (and the Windows route-maintenance ticker cannot recreate it).
	defer func() { _ = routing.RemoveClientRouting(iface.Name()) }()
	logger.Printf("tun interface %s ready (mtu %d)", iface.Name(), cc.MTU)

	var pcapWriter *pcap.Writer
	if *debug || cc.Debug != "" {
		path := cc.Debug
		if path == "" {
			path = "/tmp/vibe-vpn-client"
		}
		pcapWriter, err = pcap.Open(path + ".pcap")
		if err != nil {
			return fmt.Errorf("debug capture: %w", err)
		}
		defer pcapWriter.Close()
		logger.Printf("debug capture enabled: %s.pcap", path)
	}

	shp := shaping(cc.Shaping)
	dial, onConnected, err := clientDial(cc, logger)
	if err != nil {
		return err
	}
	client := session.NewClient(session.ClientConfig{
		Dial: func() (transport.Transport, error) {
			t, err := dial()
			if err != nil {
				return nil, err
			}
			return framing.Jitter(t, shp.Jitter), nil
		},
		Keypair:           kp,
		ServerPublic:      serverPub,
		MTU:               cc.MTU,
		Keepalive:         time.Duration(cc.Keepalive) * time.Second,
		SessionTimeout:    time.Duration(cc.SessionTimeout) * time.Second,
		HandshakeTimeout:  time.Duration(config.DefaultHandshakeTimeout) * time.Second,
		RekeyAfterPackets: cc.RekeyAfterPackets,
		RekeyAfterTime:    time.Duration(cc.RekeyAfterSeconds) * time.Second,
		ClientIP:          clientIP,
		Shaping:           shp,
		Pcap:              pcapWriter,
		Log:               logger,
		OnConnected:       onConnected,
	})

	// Control context; cancelling it (parent shutdown, or a ctl "stop"
	// request) shuts the client down gracefully.
	ctx, stop := context.WithCancel(parentCtx)
	defer stop()

	// Optional control socket for `vibe-vpn status`.
	clientStatus := func() string { return client.Stats().Dump("client") }
	var ctlSrv *ctl.Server
	if cc.Ctl != "" {
		ctlSrv, err = ctl.Serve(cc.Ctl, clientStatus, stop)
		if err != nil {
			return err
		}
		defer ctlSrv.Close()
		logger.Printf("control socket on %s", cc.Ctl)
	}
	// Persist status snapshots for the dashboard history even when the
	// dashboard is closed.
	if absCfg, err := filepath.Abs(*cfgPath); err == nil {
		rec := history.NewRecorder(history.PathForConfig(absCfg), "client", clientStatus, logger.Printf)
		go rec.Run(ctx)
	}

	// Optional Prometheus metrics endpoint on a loopback address.
	var metricsSrv *metrics.Server
	if cc.Metrics != "" {
		metricsSrv, err = metrics.Serve(cc.Metrics, func() map[string]float64 {
			st := client.Stats()
			m := map[string]float64{
				"vibe_tx_packets":             float64(st.PacketsSent.Load()),
				"vibe_tx_bytes":               float64(st.BytesSent.Load()),
				"vibe_rx_packets":             float64(st.PacketsReceived.Load()),
				"vibe_rx_bytes":               float64(st.BytesReceived.Load()),
				"vibe_dropped_total":          float64(st.PacketsDropped.Load()),
				"vibe_reconnects_total":       float64(st.Reconnects.Load()),
				"vibe_rekeys_total":           float64(st.Rekeys.Load()),
				"vibe_loss_total":             float64(st.LossTotal.Load()),
				"vibe_rtt_seconds":            st.RTT().Seconds(),
				"vibe_prev_key_opens_total":   float64(st.PrevKeyOpens.Load()),
				"vibe_batches_sent_total":     float64(st.BatchesSent.Load()),
				"vibe_batches_received_total": float64(st.BatchesReceived.Load()),
				"vibe_ptb_sent_total":         float64(st.PTBSent.Load()),
			}
			// Cumulative RTT histogram (Prometheus buckets).
			buckets := st.RTTBuckets()
			thresholds := session.RTTThresholds()
			for i, count := range buckets {
				label := fmt.Sprintf("%.0fms", thresholds[i])
				m["vibe_rtt_bucket{le=\""+label+"\"}"] = float64(count)
			}
			return m
		})
		if err != nil {
			return err
		}
		defer metricsSrv.Close()
		logger.Printf("metrics on http://%s/metrics", metricsSrv.Addr())
	}

	// SIGUSR1 dumps current statistics on demand.
	usr1 := statsSignals()
	go func() {
		for range usr1 {
			logger.Print(client.Stats().Dump("client"))
		}
	}()

	setupRouting := cc.SetupRouting && !*noRouting

	// Kill-switch: fail closed before the first dial so no traffic can leak
	// via the physical interface while the tunnel is establishing. On
	// platforms without an implementation (Windows) this warns and continues
	// without protection rather than pretending otherwise.
	if cc.KillSwitch && !*noRouting {
		allowIPs, err := resolveEndpointIPs(cc)
		if err != nil {
			return fmt.Errorf("kill_switch: %w", err)
		}
		if err := routing.SetupKillSwitch(iface.Name(), allowIPs); err != nil {
			if errors.Is(err, routing.ErrKillSwitchUnsupported) {
				logger.Printf("warning: kill_switch requested but not supported here: %v (continuing WITHOUT leak protection)", err)
			} else {
				return fmt.Errorf("kill_switch: %w", err)
			}
		} else {
			logger.Printf("kill-switch active (egress limited to tunnel, loopback and %v)", allowIPs)
			defer func() {
				if err := routing.RemoveKillSwitch(); err != nil {
					logger.Printf("warning: kill-switch removal: %v", err)
				}
			}()
		}
	}

	onAssign := func(a session.Assignment) {
		logger.Printf("assigned %s/%d (gateway %s)", a.IP, a.Prefix, a.Gateway)
		if a.IP6 != nil {
			logger.Printf("assigned IPv6 %s/%d (gateway %s)", a.IP6, a.Prefix6, a.Gateway6)
		}
		if setupRouting {
			if err := routing.SetupClientTUN(iface.Name(), a.IP, a.Prefix, a.Gateway, cc.Server, cc.MTU); err != nil {
				logger.Printf("warning: client routing setup: %v (configure routes manually)", err)
			}
			if a.IP6 != nil {
				if err := routing.SetupClientTUN6(iface.Name(), a.IP6, a.Gateway6, a.Prefix6); err != nil {
					logger.Printf("warning: client IPv6 routing setup: %v (configure routes manually)", err)
				}
			}
			if cc.SetupDNS {
				if err := routing.SetupClientDNS(iface.Name(), a.Gateway); err != nil {
					logger.Printf("warning: client DNS setup: %v (point your resolver at %s manually)", err, a.Gateway)
				}
			}
		}
	}

	// Statistics reporter.
	if cc.StatsInterval > 0 {
		go func() {
			t := time.NewTicker(time.Duration(cc.StatsInterval) * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					logger.Print(client.Stats().Dump("client"))
				}
			}
		}()
	}

	if desyncMgr != nil {
		defer desyncMgr.Stop()
	}

	if err := client.Run(ctx, iface, onAssign); err != nil && ctx.Err() == nil {
		return err
	}
	logger.Printf("shutting down")
	return nil
}

// resolveEndpointIPs resolves every configured server endpoint (server,
// udp_server, raw_server) to IP literals for the kill-switch allowlist.
// A hostname that does not resolve is a hard error: a kill-switch that
// cannot name its exception must fail closed, not start unprotected.
func resolveEndpointIPs(cc *config.Client) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, ep := range []string{cc.Server, cc.UDPServer, cc.RawServer} {
		if ep == "" {
			continue
		}
		host, _, err := net.SplitHostPort(ep)
		if err != nil {
			return nil, fmt.Errorf("endpoint %q: %w", ep, err)
		}
		if ip := net.ParseIP(host); ip != nil {
			if !seen[ip.String()] {
				seen[ip.String()] = true
				out = append(out, ip.String())
			}
			continue
		}
		ips, err := net.LookupIP(host)
		if err != nil {
			return nil, fmt.Errorf("endpoint %q: cannot resolve for kill_switch: %w", ep, err)
		}
		for _, ip := range ips {
			if !seen[ip.String()] {
				seen[ip.String()] = true
				out = append(out, ip.String())
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no server endpoint configured")
	}
	return out, nil
}

// clientDial returns a transport dialer that tries the configured transports in
// order and returns the first that succeeds. This gives the client redundancy:
// if the primary (e.g. TLS on 443) is blocked, it falls back to the next one
// (raw TCP or UDP) transparently on each reconnect.
//
// An explicit `transport:` selects exactly that carrier: `udp` never dials
// TLS even when a tls section is present, `tls` never falls back to UDP, and
// `raw` uses only raw_server. An empty selector keeps the legacy chain:
// TLS (when a tls section is present), then raw, then UDP. The UDP leg dials
// udp_server when set, otherwise server — the generated server listens for
// UDP on :4433 and TLS on :443, so generated clients set udp_server.
// transportPlan lists the carriers clientDial will try, in order, for a
// client config. It is pure so the selector semantics can be tested without
// dialing anything.
func transportPlan(cc *config.Client) []string {
	sel := cc.Transport
	plan := []string{}
	if (sel == "" || sel == "tls") && cc.TLS != nil {
		plan = append(plan, "tls")
	}
	if (sel == "" || sel == "raw") && cc.RawServer != "" {
		plan = append(plan, "raw")
	}
	if sel == "" || sel == "udp" {
		if udpAddr(cc) != "" {
			plan = append(plan, "udp")
		}
	}
	return plan
}

// udpAddr is the UDP endpoint: udp_server when set, otherwise server.
func udpAddr(cc *config.Client) string {
	if cc.UDPServer != "" {
		return cc.UDPServer
	}
	return cc.Server
}

func clientDial(cc *config.Client, logger *log.Logger) (func() (transport.Transport, error), func(), error) {
	var dialers []func() (transport.Transport, error)

	want := func(name string) bool {
		for _, n := range transportPlan(cc) {
			if n == name {
				return true
			}
		}
		return false
	}

	if want("tls") {
		d, err := tlsDialer(cc, logger)
		if err != nil {
			return nil, nil, err
		}
		dialers = append(dialers, d)
	}
	if want("raw") {
		rs := cc.RawServer
		logger.Printf("raw transport fallback to %s (obfs4-style, no TLS)", rs)
		dialers = append(dialers, func() (transport.Transport, error) {
			return rawtcp.Dial(rs)
		})
	}
	if want("udp") {
		srv := udpAddr(cc)
		if srv != "" {
			logger.Printf("udp transport fallback to %s", srv)
			dialers = append(dialers, func() (transport.Transport, error) {
				return udp.Dial(srv)
			})
		}
	}
	if len(dialers) == 0 {
		return nil, nil, fmt.Errorf("client: no transport configured (set tls, raw_server or server)")
	}

	dial, reset := rotatingDialer(dialers, logger)
	return dial, reset, nil
}

// rotatingDialer returns a dial function that tries the configured
// transports in order, but advances the starting point after each
// connection it hands out. If a dial succeeds and the subsequent session
// handshake fails (a middlebox may allow TCP connect yet block the TLS
// handshake), the next call tries the following carrier instead of
// retrying the broken one forever. The reset callback restores the
// primary order after a completed handshake.
var happyEyeballsDelay = 250 * time.Millisecond

type dialResult struct {
	idx int
	t   transport.Transport
	err error
}

func rotatingDialer(dialers []func() (transport.Transport, error), logger *log.Logger) (func() (transport.Transport, error), func()) {
	next := 0
	dial := func() (transport.Transport, error) {
		if len(dialers) == 0 {
			return nil, errors.New("client: no transport configured")
		}
		start := next
		results := make(chan dialResult, len(dialers))
		launched, received := 0, 0
		launch := func(offset int) {
			i := (start + offset) % len(dialers)
			launched++
			go func() {
				t, err := dialers[i]()
				results <- dialResult{idx: i, t: t, err: err}
			}()
		}
		launch(0)
		nextToLaunch := 1
		timer := time.NewTimer(happyEyeballsDelay)
		defer timer.Stop()
		timerC := timer.C
		var lastErr error
		for {
			select {
			case r := <-results:
				received++
				if r.err == nil {
					next = (r.idx + 1) % len(dialers)
					if pending := launched - received; pending > 0 {
						// Losers that connect later are closed so no
						// half-open carrier is leaked.
						go func(pending int) {
							for i := 0; i < pending; i++ {
								rr := <-results
								if rr.t != nil {
									_ = rr.t.Close()
								}
							}
						}(pending)
					}
					return r.t, nil
				}
				lastErr = r.err
				if logger != nil {
					logger.Printf("transport attempt failed: %v", r.err)
				}
				if received == len(dialers) {
					return nil, lastErr
				}
				if nextToLaunch < len(dialers) {
					launch(nextToLaunch)
					nextToLaunch++
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(happyEyeballsDelay)
				}
			case <-timerC:
				if nextToLaunch < len(dialers) {
					launch(nextToLaunch)
					nextToLaunch++
					if nextToLaunch < len(dialers) {
						timer.Reset(happyEyeballsDelay)
					} else {
						timerC = nil
					}
				} else {
					timerC = nil
				}
			}
		}
	}
	reset := func() { next = 0 }
	return dial, reset
}

// tlsDialer builds the TLS transport dialer for the client.
func tlsDialer(cc *config.Client, logger *log.Logger) (func() (transport.Transport, error), error) {
	var roots *x509.CertPool
	insecure := false
	if cc.TLS.CA != "" {
		pool, err := tlsx.LoadCertPool(cc.TLS.CA)
		if err != nil {
			return nil, fmt.Errorf("tls.ca: %w", err)
		}
		roots = pool
	} else {
		insecure = cc.TLS.Insecure
	}
	serverName := cc.TLS.ServerName
	if serverName == "" {
		host, _, err := net.SplitHostPort(cc.Server)
		if err != nil {
			return nil, fmt.Errorf("server address: %w", err)
		}
		serverName = host
	}
	if roots == nil && !insecure {
		return nil, fmt.Errorf("tls: set ca or insecure=true")
	}
	logger.Printf("tls transport to %s (sni %s)", cc.Server, serverName)
	fp := cc.TLS.Fingerprint
	if fp == "" {
		fp = "chrome"
	}
	return func() (transport.Transport, error) {
		return tlsx.Dial(cc.Server, serverName, roots, insecure, fp)
	}, nil
}
