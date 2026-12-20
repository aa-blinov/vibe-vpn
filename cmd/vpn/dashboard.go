package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aa-blinov/vibe-vpn/internal/config"
	"github.com/aa-blinov/vibe-vpn/internal/ctl"
	"github.com/aa-blinov/vibe-vpn/internal/history"
	"github.com/aa-blinov/vibe-vpn/internal/webui"
)

// runDashboard serves the local management dashboard for one config file:
//
//	vibe-vpn dashboard -config client.yaml [-listen 127.0.0.1:8787]
//
// The page shows live ctl status, throughput, logs, lets the operator
// connect/disconnect the client and edit the profile. It binds a loopback
// address only and protects every /api/ request with a per-process token
// embedded in the served HTML.
func runDashboard(args []string) error {
	fs := flag.NewFlagSet("dashboard", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to the client or server YAML configuration")
	listen := fs.String("listen", "127.0.0.1:8787", "loopback listen address for the dashboard")
	_ = fs.Parse(args)
	if *cfgPath == "" {
		return errors.New("dashboard: -config is required")
	}
	ctrl, err := newDashboardController(*cfgPath)
	if err != nil {
		return err
	}
	logger := log.New(os.Stderr, "vibe-vpn dashboard: ", log.LstdFlags)
	srv, err := webui.Start(webui.Options{Listen: *listen, Controller: ctrl, Logger: logger})
	if err != nil {
		return err
	}
	defer srv.Close()
	fmt.Printf("vibe-vpn dashboard listening on http://%s (role=%s, config=%s)\n",
		srv.Addr(), ctrl.Role(), ctrl.ConfigPath())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	<-ctx.Done()
	return nil
}

// dashboardController implements webui.Controller on top of config, ctl and
// the existing quick/service lifecycle helpers.
type dashboardController struct {
	cfgPath string
	role    string
	mu      sync.Mutex // serializes config writes and connect/disconnect
	histMu  sync.Mutex
	nextHis time.Time
}

func newDashboardController(cfgPath string) (*dashboardController, error) {
	abs, err := filepath.Abs(cfgPath)
	if err != nil {
		return nil, err
	}
	cfg, err := config.Load(abs)
	if err != nil {
		return nil, err
	}
	switch {
	case cfg.Client != nil && cfg.Server != nil:
		return nil, fmt.Errorf("dashboard: %s contains both client and server sections", abs)
	case cfg.Client != nil:
		return &dashboardController{cfgPath: abs, role: "client"}, nil
	case cfg.Server != nil:
		return &dashboardController{cfgPath: abs, role: "server"}, nil
	default:
		return nil, fmt.Errorf("dashboard: %s has no client or server section", abs)
	}
}

func (d *dashboardController) Role() string       { return d.role }
func (d *dashboardController) ConfigPath() string { return d.cfgPath }

// ctlPath returns the configured control socket for the role, or "".
func ctlPath(cfg *config.File, role string) string {
	if role == "client" && cfg.Client != nil {
		return cfg.Client.Ctl
	}
	if role == "server" && cfg.Server != nil {
		return cfg.Server.Ctl
	}
	return ""
}

type queryResult struct {
	raw string
	err error
}

func queryCtl(ctx context.Context, sock string) (string, error) {
	ch := make(chan queryResult, 1)
	go func() {
		raw, err := ctl.Query(sock)
		ch <- queryResult{raw: raw, err: err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r := <-ch:
		return r.raw, r.err
	}
}

func (d *dashboardController) Status(ctx context.Context) webui.StatusResult {
	res := webui.StatusResult{UpdatedAt: time.Now().UTC(), Service: dashboardServiceState()}
	cfg, err := config.Load(d.cfgPath)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	sock := ctlPath(cfg, d.role)
	if sock == "" {
		res.Error = "no control socket configured (set ctl: in the config)"
		return res
	}
	raw, err := queryCtl(ctx, sock)
	if err != nil {
		res.Error = "cannot reach daemon: " + err.Error()
		return res
	}
	res.Connected = true
	res.Raw = strings.TrimSpace(raw)
	res.Fields = parseStatusFields(raw)
	res.Metrics = normalizeMetrics(res.Fields, d.role)
	d.recordHistory(raw)
	return res
}

// recordHistory appends a snapshot when the daemon's own recorder is not
// writing (older binaries or roles without a daemon recorder). The daemon
// writes every 5 s; a 6 s gap lets the dashboard act as a fallback without
// duplicating its samples.
func (d *dashboardController) recordHistory(raw string) {
	now := time.Now()
	d.histMu.Lock()
	if now.Before(d.nextHis) {
		d.histMu.Unlock()
		return
	}
	d.nextHis = now.Add(4 * time.Second)
	d.histMu.Unlock()
	s := history.ParseStatus(raw, d.role)
	_, _ = history.AppendIfStale(history.PathForConfig(d.cfgPath), s, 6*time.Second)
}

// History returns downsampled snapshots for the requested window. If the
// history file has no sample from the last 6 seconds it first takes a fresh
// status snapshot (helpful on first open, or with an older daemon that does
// not run its own recorder).
func (d *dashboardController) History(ctx context.Context, minutes int) webui.HistoryResult {
	if minutes < 1 {
		minutes = 1
	}
	if minutes > 24*60*7 {
		minutes = 24 * 60 * 7
	}
	path := history.PathForConfig(d.cfgPath)
	if last, ok := history.LastTimestamp(path); !ok || time.Now().Unix()-last >= 6 {
		_ = d.Status(ctx)
	}
	since := time.Now().Add(-time.Duration(minutes) * time.Minute)
	samples, avail, err := history.Read(path, since, history.DefaultMaxPoints)
	res := webui.HistoryResult{
		Path:            path,
		Available:       avail,
		RangeMinutes:    minutes,
		IntervalSeconds: int(history.DefaultInterval / time.Second),
		Samples:         samples,
	}
	if err != nil {
		res.Error = err.Error()
	}
	return res
}

// Sessions returns the authenticated clients of a server profile over the
// daemon's ctl "sessions" command. Client profiles have no remote clients.
func (d *dashboardController) Sessions(_ context.Context) webui.SessionsResult {
	if d.role != "server" {
		return webui.SessionsResult{Sessions: []webui.ClientSession{}}
	}
	cfg, err := config.Load(d.cfgPath)
	if err != nil {
		return webui.SessionsResult{Sessions: []webui.ClientSession{}, Error: err.Error()}
	}
	sock := ctlPath(cfg, d.role)
	if sock == "" {
		return webui.SessionsResult{Sessions: []webui.ClientSession{}, Error: "no control socket configured (set ctl: in the config)"}
	}
	raw, err := ctl.Request(sock, "sessions")
	if err != nil {
		return webui.SessionsResult{Sessions: []webui.ClientSession{}, Error: "cannot reach daemon: " + err.Error()}
	}
	var out []webui.ClientSession
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &out); err != nil {
		return webui.SessionsResult{
			Sessions: []webui.ClientSession{},
			Error:    "the running server does not expose session details; restart it with the current binary",
		}
	}
	if out == nil {
		out = []webui.ClientSession{}
	}
	return webui.SessionsResult{Available: true, Sessions: out}
}

// parseStatusFields turns "key=value key2=value2" into a map. Tokens without
// '=' (such as a role prefix) are skipped.
func parseStatusFields(raw string) map[string]string {
	fields := make(map[string]string)
	for _, tok := range strings.Fields(raw) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok || k == "" {
			continue
		}
		fields[k] = v
	}
	return fields
}

func statusFloat(fields map[string]string, key string) float64 {
	v, ok := fields[key]
	if !ok || v == "" {
		return 0
	}
	v = strings.TrimSuffix(v, "ms")
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0
	}
	return f
}

func parsePair(v string) (float64, float64, bool) {
	a, b, ok := strings.Cut(v, "/")
	if !ok {
		return 0, 0, false
	}
	x, err1 := strconv.ParseFloat(a, 64)
	y, err2 := strconv.ParseFloat(b, 64)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return x, y, true
}

func normalizeMetrics(fields map[string]string, role string) webui.Metrics {
	var m webui.Metrics
	if role == "server" {
		if pkts, bytes, ok := parsePair(fields["tx"]); ok {
			m.TxPackets, m.TxBytes = pkts, bytes
		}
		if pkts, bytes, ok := parsePair(fields["rx"]); ok {
			m.RxPackets, m.RxBytes = pkts, bytes
		}
		m.Sessions = statusFloat(fields, "sessions")
		m.Pending = statusFloat(fields, "pending")
		m.Handshakes = statusFloat(fields, "handshakes")
		m.Dropped = statusFloat(fields, "dropped")
		return m
	}
	m.TxPackets = statusFloat(fields, "tx_pkts")
	m.TxBytes = statusFloat(fields, "tx_bytes")
	m.RxPackets = statusFloat(fields, "rx_pkts")
	m.RxBytes = statusFloat(fields, "rx_bytes")
	m.RTTMs = statusFloat(fields, "rtt")
	m.LossPercent = statusFloat(fields, "loss")
	m.Dropped = statusFloat(fields, "dropped")
	m.Handshakes = statusFloat(fields, "handshakes")
	m.Reconnects = statusFloat(fields, "reconnects")
	m.Rekeys = statusFloat(fields, "rekeys")
	m.Migrations = statusFloat(fields, "migrations")
	m.BatchesTx = statusFloat(fields, "batches_tx")
	m.BatchesRx = statusFloat(fields, "batches_rx")
	m.PTB = statusFloat(fields, "ptb")
	m.Sessions = statusFloat(fields, "sessions")
	m.Pending = statusFloat(fields, "pending")
	return m
}

// Logs returns the tail of the daemon log. quick up and the dashboard daemon
// write to <ctl>.log; services log through their service manager.
func (d *dashboardController) Logs(_ context.Context, lines int) webui.LogsResult {
	if d.role == "server" {
		return webui.LogsResult{
			Path:      "journalctl -u vibe-vpn-server",
			Available: true,
			Lines:     []string{"Server logs are managed by the service manager: journalctl -u vibe-vpn-server"},
		}
	}
	cfg, err := config.Load(d.cfgPath)
	if err != nil {
		return webui.LogsResult{Lines: []string{"config: " + err.Error()}}
	}
	if cfg.Client == nil || cfg.Client.Ctl == "" {
		return webui.LogsResult{Lines: []string{"No control socket configured; set ctl: in the client profile."}}
	}
	path := cfg.Client.Ctl + ".log"
	res := webui.LogsResult{Path: path}
	tail, ok := readTail(path, lines, 64*1024)
	res.Available = ok
	if ok {
		res.Lines = tail
	}
	return res
}

// readTail reads up to maxBytes from the end of path and returns at most lines
// non-empty lines.
func readTail(path string, lines, maxBytes int) ([]string, bool) {
	f, err := os.Open(path) // #nosec G304 -- path is derived from the operator's own ctl setting
	if err != nil {
		return nil, false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		return nil, false
	}
	start := int64(0)
	if st.Size() > int64(maxBytes) {
		start = st.Size() - int64(maxBytes)
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)))
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.TrimRight(text, "\n")
	if text == "" {
		return nil, true
	}
	all := strings.Split(text, "\n")
	if lines > 0 && len(all) > lines {
		all = all[len(all)-lines:]
	}
	return all, true
}

func (d *dashboardController) Config(_ context.Context) (any, error) {
	cfg, err := config.Load(d.cfgPath)
	if err != nil {
		return nil, err
	}
	if d.role == "client" {
		if cfg.Client == nil {
			return nil, errors.New("config file has no client section")
		}
		return clientConfigView(cfg.Client), nil
	}
	if cfg.Server == nil {
		return nil, errors.New("config file has no server section")
	}
	return serverConfigView(cfg.Server), nil
}

func (d *dashboardController) SaveConfig(_ context.Context, body []byte) (any, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cfg, err := config.Load(d.cfgPath)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if d.role == "client" {
		if cfg.Client == nil {
			return nil, errors.New("config file has no client section")
		}
		var v webui.ClientConfigView
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("config: invalid JSON: %w", err)
		}
		applyClientConfig(cfg.Client, v)
		cfg.Client.ApplyDefaults()
		if err := config.Save(d.cfgPath, cfg); err != nil {
			return nil, err
		}
		saved, err := config.Load(d.cfgPath)
		if err != nil {
			return nil, err
		}
		return clientConfigView(saved.Client), nil
	}
	if cfg.Server == nil {
		return nil, errors.New("config file has no server section")
	}
	var v webui.ServerConfigView
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("config: invalid JSON: %w", err)
	}
	applyServerConfig(cfg.Server, v)
	cfg.Server.ApplyDefaults()
	if err := config.Save(d.cfgPath, cfg); err != nil {
		return nil, err
	}
	saved, err := config.Load(d.cfgPath)
	if err != nil {
		return nil, err
	}
	return serverConfigView(saved.Server), nil
}

func clientConfigView(c *config.Client) webui.ClientConfigView {
	v := webui.ClientConfigView{
		Server:              c.Server,
		Transport:           c.Transport,
		UDPServer:           c.UDPServer,
		RawServer:           c.RawServer,
		MTU:                 c.MTU,
		Keepalive:           c.Keepalive,
		SessionTimeout:      c.SessionTimeout,
		RekeyAfterPackets:   c.RekeyAfterPackets,
		RekeyAfterSeconds:   c.RekeyAfterSeconds,
		SetupRouting:        c.SetupRouting,
		SetupDNS:            c.SetupDNS,
		KillSwitch:          c.KillSwitch,
		Metrics:             c.Metrics,
		Ctl:                 c.Ctl,
		StatsInterval:       c.StatsInterval,
		ServerPublicKey:     c.ServerPublicKey,
		PrivateKeySet:       c.PrivateKey != "" || c.PrivateKeyEncrypted != "",
		PrivateKeyEncrypted: c.PrivateKeyEncrypted != "",
		Shaping:             shapingView(c.Shaping),
	}
	if c.TLS != nil {
		v.TLS = &webui.ClientTLSView{
			ServerName:  c.TLS.ServerName,
			CA:          c.TLS.CA,
			Insecure:    c.TLS.Insecure,
			Fingerprint: c.TLS.Fingerprint,
		}
	}
	if c.Desync != nil {
		v.Desync = &webui.DesyncView{
			Enabled:   c.Desync.Enabled,
			NFQWS:     c.Desync.NFQWS,
			Queue:     c.Desync.Queue,
			DPIDesync: c.Desync.DPIDesync,
			SplitPos:  c.Desync.SplitPos,
			Fooling:   c.Desync.Fooling,
			Strategy:  c.Desync.Strategy,
			LuaDir:    c.Desync.LuaDir,
		}
	}
	return v
}

func serverConfigView(s *config.Server) webui.ServerConfigView {
	v := webui.ServerConfigView{
		Listen:               s.Listen,
		Transport:            s.Transport,
		Interface:            s.Interface,
		Subnet:               s.Subnet,
		Subnet6:              s.Subnet6,
		DNS:                  s.DNS,
		OutboundInterface:    s.OutboundInterface,
		NAT:                  s.NAT,
		MTU:                  s.MTU,
		Keepalive:            s.Keepalive,
		SessionTimeout:       s.SessionTimeout,
		MaxSessions:          s.MaxSessions,
		MaxPendingHandshakes: s.MaxPendingHandshakes,
		StatsInterval:        s.StatsInterval,
		Metrics:              s.Metrics,
		Ctl:                  s.Ctl,
		Peers:                append([]string(nil), s.Peers...),
		PrivateKeySet:        s.PrivateKey != "" || s.PrivateKeyEncrypted != "",
		PrivateKeyEncrypted:  s.PrivateKeyEncrypted != "",
		Shaping:              shapingView(s.Shaping),
	}
	if s.TLS != nil {
		v.TLS = &webui.ServerTLSView{
			Listen:   s.TLS.Listen,
			Cert:     s.TLS.Cert,
			Key:      s.TLS.Key,
			FakeRoot: s.TLS.FakeRoot,
		}
	}
	if s.Raw != nil {
		v.Raw = &webui.ServerRawView{Listen: s.Raw.Listen}
	}
	return v
}

func shapingView(s config.Shaping) webui.ShapingView {
	return webui.ShapingView{
		Padding:        s.Padding,
		PadTo:          s.PadTo,
		Bucket:         s.Bucket,
		RandMax:        s.RandMax,
		DecoyIntervalS: s.DecoyIntervalS,
		JitterMaxMs:    s.JitterMaxMs,
		PacingMbps:     s.PacingMbps,
	}
}

func applyShaping(dst *config.Shaping, v webui.ShapingView) {
	*dst = config.Shaping{
		Padding:        strings.TrimSpace(v.Padding),
		PadTo:          v.PadTo,
		Bucket:         v.Bucket,
		RandMax:        v.RandMax,
		DecoyIntervalS: v.DecoyIntervalS,
		JitterMaxMs:    v.JitterMaxMs,
		PacingMbps:     v.PacingMbps,
	}
}

// applyClientConfig copies editable fields; private key material, the pinned
// server public key and client_ip stay exactly as they are in the file.
func applyClientConfig(c *config.Client, v webui.ClientConfigView) {
	c.Server = strings.TrimSpace(v.Server)
	c.Transport = strings.TrimSpace(v.Transport)
	c.UDPServer = strings.TrimSpace(v.UDPServer)
	c.RawServer = strings.TrimSpace(v.RawServer)
	c.MTU = v.MTU
	c.Keepalive = v.Keepalive
	c.SessionTimeout = v.SessionTimeout
	c.RekeyAfterPackets = v.RekeyAfterPackets
	c.RekeyAfterSeconds = v.RekeyAfterSeconds
	c.SetupRouting = v.SetupRouting
	c.SetupDNS = v.SetupDNS
	c.KillSwitch = v.KillSwitch
	c.Metrics = strings.TrimSpace(v.Metrics)
	c.Ctl = strings.TrimSpace(v.Ctl)
	c.StatsInterval = v.StatsInterval

	if v.TLS == nil {
		c.TLS = nil
	} else {
		if c.TLS == nil {
			c.TLS = &config.ClientTLS{}
		}
		c.TLS.ServerName = strings.TrimSpace(v.TLS.ServerName)
		c.TLS.CA = strings.TrimSpace(v.TLS.CA)
		c.TLS.Insecure = v.TLS.Insecure
		c.TLS.Fingerprint = strings.TrimSpace(v.TLS.Fingerprint)
	}

	if v.Desync == nil {
		c.Desync = nil
	} else {
		if c.Desync == nil {
			c.Desync = &config.Desync{}
		}
		d := c.Desync
		d.Enabled = v.Desync.Enabled
		d.NFQWS = strings.TrimSpace(v.Desync.NFQWS)
		d.Queue = v.Desync.Queue
		d.DPIDesync = strings.TrimSpace(v.Desync.DPIDesync)
		d.SplitPos = strings.TrimSpace(v.Desync.SplitPos)
		d.Fooling = strings.TrimSpace(v.Desync.Fooling)
		d.Strategy = strings.TrimSpace(v.Desync.Strategy)
		d.LuaDir = strings.TrimSpace(v.Desync.LuaDir)
	}
	applyShaping(&c.Shaping, v.Shaping)
}

func applyServerConfig(s *config.Server, v webui.ServerConfigView) {
	s.Listen = strings.TrimSpace(v.Listen)
	s.Transport = strings.TrimSpace(v.Transport)
	s.Interface = strings.TrimSpace(v.Interface)
	s.Subnet = strings.TrimSpace(v.Subnet)
	s.Subnet6 = strings.TrimSpace(v.Subnet6)
	s.DNS = strings.TrimSpace(v.DNS)
	s.OutboundInterface = strings.TrimSpace(v.OutboundInterface)
	s.NAT = v.NAT
	s.MTU = v.MTU
	s.Keepalive = v.Keepalive
	s.SessionTimeout = v.SessionTimeout
	s.MaxSessions = v.MaxSessions
	s.MaxPendingHandshakes = v.MaxPendingHandshakes
	s.StatsInterval = v.StatsInterval
	s.Metrics = strings.TrimSpace(v.Metrics)
	s.Ctl = strings.TrimSpace(v.Ctl)

	peers := make([]string, 0, len(v.Peers))
	for _, peer := range v.Peers {
		if p := strings.TrimSpace(peer); p != "" {
			peers = append(peers, p)
		}
	}
	if len(peers) == 0 {
		s.Peers = nil
	} else {
		s.Peers = peers
	}

	if v.TLS == nil {
		s.TLS = nil
	} else {
		if s.TLS == nil {
			s.TLS = &config.ServerTLS{}
		}
		s.TLS.Listen = strings.TrimSpace(v.TLS.Listen)
		s.TLS.Cert = strings.TrimSpace(v.TLS.Cert)
		s.TLS.Key = strings.TrimSpace(v.TLS.Key)
		s.TLS.FakeRoot = strings.TrimSpace(v.TLS.FakeRoot)
	}
	if v.Raw == nil {
		s.Raw = nil
	} else {
		s.Raw = &config.ServerRaw{Listen: strings.TrimSpace(v.Raw.Listen)}
	}
	applyShaping(&s.Shaping, v.Shaping)
}

// Connect starts the client daemon when the control socket is not answering
// yet and waits until it comes up. It needs the same privileges as running
// the client directly (root on Linux, Administrator on Windows for TUN/routes).
func (d *dashboardController) Connect(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.role != "client" {
		return errors.New("connect is only available for client profiles; the server is managed by its service manager")
	}
	cfg, err := config.Load(d.cfgPath)
	if err != nil {
		return err
	}
	if cfg.Client == nil {
		return errors.New("config file has no client section")
	}
	cc := cfg.Client
	if err := cc.Validate(); err != nil {
		return err
	}
	if cc.Ctl == "" {
		return errors.New("client config must set ctl: so the dashboard can track and stop the tunnel")
	}
	if _, err := ctl.Query(cc.Ctl); err == nil {
		return nil
	}
	pid, logPath, err := spawnClientDaemon(cc, d.cfgPath)
	if err != nil {
		return fmt.Errorf("start client: %w", err)
	}
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if _, err := ctl.Query(cc.Ctl); err == nil {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	if tail, ok := readTail(logPath, 4, 8*1024); ok && len(tail) > 0 {
		return fmt.Errorf("client (pid %d) did not come up: %s", pid, strings.Join(tail, " | "))
	}
	return fmt.Errorf("client (pid %d) did not come up; see %s (run the dashboard with root/Administrator privileges)", pid, logPath)
}

// Disconnect asks the running client to stop over its ctl socket and waits
// for the socket to disappear.
func (d *dashboardController) Disconnect(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.role != "client" {
		return errors.New("disconnect is only available for client profiles")
	}
	cfg, err := config.Load(d.cfgPath)
	if err != nil {
		return err
	}
	if cfg.Client == nil || cfg.Client.Ctl == "" {
		return errors.New("client config has no control socket (ctl:)")
	}
	sock := cfg.Client.Ctl
	if _, err := ctl.Query(sock); err != nil {
		return nil // already stopped
	}
	if err := ctl.Stop(sock); err != nil {
		return fmt.Errorf("stop client: %w", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if _, err := ctl.Query(sock); err != nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("client did not stop in time")
}

// dashboardServiceState caches the platform service state for two seconds so
// status polling does not spawn sc.exe/systemctl every second.
func dashboardServiceState() string {
	dashServiceMu.Lock()
	defer dashServiceMu.Unlock()
	if time.Since(dashServiceAt) < 2*time.Second {
		return dashServiceVal
	}
	dashServiceVal = dashboardServiceStateRaw()
	dashServiceAt = time.Now()
	return dashServiceVal
}

var (
	dashServiceMu  sync.Mutex
	dashServiceAt  time.Time
	dashServiceVal string
)
