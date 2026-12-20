package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aa-blinov/vibe-vpn/internal/config"
	"github.com/aa-blinov/vibe-vpn/internal/ctl"
	"github.com/aa-blinov/vibe-vpn/internal/history"
	"github.com/aa-blinov/vibe-vpn/internal/webui"
)

func testClientYAML(sock string) string {
	return fmt.Sprintf(`client:
  server: old.example.com:443
  private_key: SECRETCLIENTKEY
  server_public_key: SERVERPUB
  mtu: 1280
  setup_routing: true
  ctl: %s
`, sock)
}

func testServerYAML(sock string) string {
	return fmt.Sprintf(`server:
  listen: 0.0.0.0:4433
  private_key: SECRETSERVERKEY
  interface: vpn0
  subnet: 10.77.0.0/16
  outbound_interface: eth0
  nat: true
  mtu: 1280
  ctl: %s
`, sock)
}

func TestDashboardControllerClientConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "client.yaml")
	sock := filepath.Join(dir, "client.sock")
	if err := os.WriteFile(cfgPath, []byte(testClientYAML(sock)), 0o600); err != nil {
		t.Fatal(err)
	}
	ctrl, err := newDashboardController(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if ctrl.Role() != "client" || ctrl.ConfigPath() != cfgPath {
		t.Fatalf("role=%q path=%q", ctrl.Role(), ctrl.ConfigPath())
	}
	ctx := context.Background()
	rawView, err := ctrl.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	view, ok := rawView.(webui.ClientConfigView)
	if !ok {
		t.Fatalf("Config returned %T", rawView)
	}
	if view.Server != "old.example.com:443" || view.MTU != 1280 || !view.SetupRouting {
		t.Fatalf("unexpected view: %+v", view)
	}
	if !view.PrivateKeySet || view.PrivateKeyEncrypted || view.ServerPublicKey != "SERVERPUB" {
		t.Fatalf("key flags wrong: %+v", view)
	}
	if view.Ctl != sock || view.TLS != nil || view.Desync != nil {
		t.Fatalf("unexpected optional sections: %+v", view)
	}

	// Edit connection fields, enable TLS and desync, save.
	view.Server = "new.example.com:8443"
	view.Transport = "tls"
	view.MTU = 1300
	view.SetupDNS = true
	view.KillSwitch = true
	view.Shaping.Padding = "web"
	view.Shaping.DecoyIntervalS = 2
	view.Shaping.PacingMbps = 50
	view.TLS = &webui.ClientTLSView{ServerName: "new.example.com", Insecure: true, Fingerprint: "firefox"}
	view.Desync = &webui.DesyncView{Enabled: true, NFQWS: "/usr/local/bin/nfqws2", Strategy: "multisplit:pos=1", LuaDir: "/opt/zapret/lua"}
	body, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	savedAny, err := ctrl.SaveConfig(ctx, body)
	if err != nil {
		t.Fatal(err)
	}
	saved, ok := savedAny.(webui.ClientConfigView)
	if !ok {
		t.Fatalf("SaveConfig returned %T", savedAny)
	}
	if saved.Server != "new.example.com:8443" || saved.MTU != 1300 || !saved.SetupDNS || !saved.KillSwitch {
		t.Fatalf("saved view mismatch: %+v", saved)
	}
	if saved.TLS == nil || saved.TLS.ServerName != "new.example.com" || !saved.TLS.Insecure || saved.TLS.Fingerprint != "firefox" {
		t.Fatalf("saved TLS view: %+v", saved.TLS)
	}
	if saved.Desync == nil || !saved.Desync.Enabled || saved.Desync.Strategy != "multisplit:pos=1" {
		t.Fatalf("saved desync view: %+v", saved.Desync)
	}
	if saved.Shaping.Padding != "web" || saved.Shaping.PacingMbps != 50 || saved.Shaping.DecoyIntervalS != 2 {
		t.Fatalf("saved shaping view: %+v", saved.Shaping)
	}

	reloaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	c := reloaded.Client
	if c == nil {
		t.Fatal("saved config lost client section")
	}
	if c.PrivateKey != "SECRETCLIENTKEY" || c.ServerPublicKey != "SERVERPUB" {
		t.Fatalf("secret/public key changed: %+v", c)
	}
	if c.Server != "new.example.com:8443" || c.Transport != "tls" || c.MTU != 1300 {
		t.Fatalf("saved connection fields: %+v", c)
	}
	if c.TLS == nil || !c.TLS.Insecure || c.TLS.Fingerprint != "firefox" {
		t.Fatalf("saved config TLS: %+v", c.TLS)
	}
	if c.Desync == nil || c.Desync.NFQWS != "/usr/local/bin/nfqws2" || c.Desync.LuaDir != "/opt/zapret/lua" {
		t.Fatalf("saved config desync: %+v", c.Desync)
	}
	if c.Ctl != sock || c.SetupDNS != true || c.KillSwitch != true {
		t.Fatalf("saved client misc: %+v", c)
	}

	// Validation failure must not touch the file.
	bad := saved
	bad.MTU = 10
	badBody, _ := json.Marshal(bad)
	if _, err := ctrl.SaveConfig(ctx, badBody); err == nil {
		t.Fatal("SaveConfig accepted MTU 10")
	}
	afterBad, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(afterBad), "mtu: 1300") {
		t.Fatalf("file changed on failed validation:\n%s", afterBad)
	}
	if _, err := ctrl.SaveConfig(ctx, []byte(`{"unknown_field": 1}`)); err == nil {
		t.Fatal("SaveConfig accepted an unknown JSON field")
	}

	// Disable TLS and desync by sending null / omitting desync, and confirm
	// the sections disappear.
	saved.TLS = nil
	saved.Desync = nil
	saved.Transport = ""
	disableBody, _ := json.Marshal(saved)
	againAny, err := ctrl.SaveConfig(ctx, disableBody)
	if err != nil {
		t.Fatal(err)
	}
	again := againAny.(webui.ClientConfigView)
	if again.TLS != nil || again.Desync != nil {
		t.Fatalf("disabled sections remain: tls=%+v desync=%+v", again.TLS, again.Desync)
	}
	final, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if final.Client.TLS != nil || final.Client.Desync != nil {
		t.Fatalf("saved file still has tls/desync: %+v %+v", final.Client.TLS, final.Client.Desync)
	}
	if final.Client.PrivateKey != "SECRETCLIENTKEY" {
		t.Fatal("private key lost on second save")
	}
}

func TestDashboardControllerServerConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "server.yaml")
	sock := filepath.Join(dir, "server.sock")
	if err := os.WriteFile(cfgPath, []byte(testServerYAML(sock)), 0o600); err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")
	fakeRoot := filepath.Join(dir, "www")
	for _, f := range []string{certFile, keyFile} {
		if err := os.WriteFile(f, []byte("dummy"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(fakeRoot, 0o700); err != nil {
		t.Fatal(err)
	}

	ctrl, err := newDashboardController(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rawView, err := ctrl.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	view, ok := rawView.(webui.ServerConfigView)
	if !ok {
		t.Fatalf("Config returned %T", rawView)
	}
	if view.Listen != "0.0.0.0:4433" || view.Interface != "vpn0" || view.Subnet != "10.77.0.0/16" {
		t.Fatalf("unexpected server view: %+v", view)
	}
	if !view.PrivateKeySet || !view.NAT || view.TLS != nil || view.Raw != nil {
		t.Fatalf("unexpected flags: %+v", view)
	}

	view.Ctl = sock
	view.MTU = 1360
	// Edit listeners, enable TLS + raw, update peers and shaping.
	view.DNS = "1.1.1.1:53"
	view.MaxPendingHandshakes = 512
	view.TLS = &webui.ServerTLSView{Listen: "0.0.0.0:443", Cert: certFile, Key: keyFile, FakeRoot: fakeRoot}
	view.Raw = &webui.ServerRawView{Listen: "0.0.0.0:4444"}
	view.Peers = []string{"clientkey1", "  clientkey2  ", "", "   "}
	view.Shaping = webui.ShapingView{Padding: "bucket", Bucket: 128, DecoyIntervalS: 2}
	body, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	savedAny, err := ctrl.SaveConfig(ctx, body)
	if err != nil {
		t.Fatal(err)
	}
	saved := savedAny.(webui.ServerConfigView)
	if saved.MTU != 1360 || saved.DNS != "1.1.1.1:53" || saved.MaxPendingHandshakes != 512 {
		t.Fatalf("saved server view: %+v", saved)
	}
	if saved.TLS == nil || saved.TLS.Listen != "0.0.0.0:443" || saved.TLS.FakeRoot != fakeRoot {
		t.Fatalf("saved TLS: %+v", saved.TLS)
	}
	if saved.Raw == nil || saved.Raw.Listen != "0.0.0.0:4444" {
		t.Fatalf("saved raw: %+v", saved.Raw)
	}
	if strings.Join(saved.Peers, ",") != "clientkey1,clientkey2" {
		t.Fatalf("saved peers = %#v", saved.Peers)
	}
	if saved.Shaping.Padding != "bucket" || saved.Shaping.Bucket != 128 {
		t.Fatalf("saved shaping: %+v", saved.Shaping)
	}

	reloaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s := reloaded.Server
	if s.PrivateKey != "SECRETSERVERKEY" {
		t.Fatalf("server private key changed: %+v", s)
	}
	if s.MTU != 1360 || s.TLS == nil || s.Raw == nil || len(s.Peers) != 2 {
		t.Fatalf("saved server config: %+v", s)
	}

	// Invalid subnet is rejected and leaves the file intact.
	bad := saved
	bad.Subnet = "not-a-subnet"
	badBody, _ := json.Marshal(bad)
	if _, err := ctrl.SaveConfig(ctx, badBody); err == nil {
		t.Fatal("SaveConfig accepted an invalid subnet")
	}
	raw, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(raw), "subnet: 10.77.0.0/16") {
		t.Fatalf("file mutated by failed validation:\n%s", raw)
	}

	// Disable TLS and raw again.
	saved.TLS = nil
	saved.Raw = nil
	offBody, _ := json.Marshal(saved)
	offAny, err := ctrl.SaveConfig(ctx, offBody)
	if err != nil {
		t.Fatal(err)
	}
	off := offAny.(webui.ServerConfigView)
	if off.TLS != nil || off.Raw != nil {
		t.Fatalf("TLS/raw not disabled: %+v %+v", off.TLS, off.Raw)
	}
}

func TestDashboardControllerStatusAndLogs(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "client.sock")
	var mu sync.Mutex
	statusText := ""
	setStatus := func(s string) {
		mu.Lock()
		statusText = s
		mu.Unlock()
	}
	ctlSrv, err := ctl.Serve(sock, func() string {
		mu.Lock()
		defer mu.Unlock()
		return statusText
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctlSrv.Close() })

	cfgPath := filepath.Join(dir, "client.yaml")
	if err := os.WriteFile(cfgPath, []byte(testClientYAML(sock)), 0o600); err != nil {
		t.Fatal(err)
	}
	ctrl, err := newDashboardController(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	setStatus("role=client tx_pkts=10 tx_bytes=2048 rx_pkts=20 rx_bytes=4096 dropped=1 handshakes=2 reconnects=1 rekeys=3 rtt=83.5ms loss=0.5 batches_tx=4 batches_rx=5 migrations=2 ptb=6")
	st := ctrl.Status(ctx)
	if !st.Connected || st.Raw == "" || st.Fields["role"] != "client" {
		t.Fatalf("status = %+v", st)
	}
	m := st.Metrics
	if m.TxPackets != 10 || m.TxBytes != 2048 || m.RxPackets != 20 || m.RxBytes != 4096 ||
		m.Dropped != 1 || m.Handshakes != 2 || m.Reconnects != 1 || m.Rekeys != 3 ||
		m.RTTMs != 83.5 || m.LossPercent != 0.5 || m.BatchesTx != 4 || m.BatchesRx != 5 ||
		m.Migrations != 2 || m.PTB != 6 {
		t.Fatalf("client metrics = %+v", m)
	}

	// A dead socket path yields a readable error instead of a connected result.
	deadPath := filepath.Join(dir, "dead.yaml")
	if err := os.WriteFile(deadPath, []byte(testClientYAML(filepath.Join(dir, "missing.sock"))), 0o600); err != nil {
		t.Fatal(err)
	}
	deadCtrl, err := newDashboardController(deadPath)
	if err != nil {
		t.Fatal(err)
	}
	st = deadCtrl.Status(ctx)
	if st.Connected || !strings.Contains(st.Error, "cannot reach daemon") {
		t.Fatalf("dead status = %+v", st)
	}

	// Server status uses the compact tx=pkts/bytes form.
	setStatus("sessions=2 pending=1 handshakes=7 dropped=3 tx=11/2200 rx=13/3300")
	serverCfg := filepath.Join(dir, "server.yaml")
	if err := os.WriteFile(serverCfg, []byte(testServerYAML(sock)), 0o600); err != nil {
		t.Fatal(err)
	}
	srvCtrl, err := newDashboardController(serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	st = srvCtrl.Status(ctx)
	if !st.Connected {
		t.Fatalf("server status = %+v", st)
	}
	sm := st.Metrics
	if sm.Sessions != 2 || sm.Pending != 1 || sm.Handshakes != 7 || sm.Dropped != 3 ||
		sm.TxPackets != 11 || sm.TxBytes != 2200 || sm.RxPackets != 13 || sm.RxBytes != 3300 {
		t.Fatalf("server metrics = %+v", sm)
	}

	// Logs tail from <ctl>.log.
	logPath := sock + ".log"
	var lines []string
	for i := 0; i < 100; i++ {
		lines = append(lines, fmt.Sprintf("line-%d", i))
	}
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\r\n")+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := ctrl.Logs(ctx, 5)
	if !logs.Available || logs.Path != logPath || len(logs.Lines) != 5 {
		t.Fatalf("logs = %+v", logs)
	}
	if logs.Lines[0] != "line-95" || logs.Lines[4] != "line-99" {
		t.Fatalf("log tail = %#v", logs.Lines)
	}
	// Missing log file is reported, not an error.
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	logs = ctrl.Logs(ctx, 5)
	if logs.Available || logs.Path != logPath || len(logs.Lines) != 0 {
		t.Fatalf("missing logs = %+v", logs)
	}
	// Large files are read from the end.
	big := strings.Repeat("filler line\n", 20000) + "tail-marker\n"
	if len(big) < 64*1024 {
		t.Fatal("test file unexpectedly small")
	}
	if err := os.WriteFile(logPath, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	logs = ctrl.Logs(ctx, 3)
	if !logs.Available || len(logs.Lines) != 3 || logs.Lines[2] != "tail-marker" {
		t.Fatalf("large log tail = %+v", logs)
	}
	// Server role explains where its logs live.
	srvs := srvCtrl.Logs(ctx, 10)
	if !srvs.Available || !strings.Contains(srvs.Lines[0], "journalctl") {
		t.Fatalf("server logs = %+v", srvs)
	}
}

func TestDashboardControllerHistory(t *testing.T) {
	dir, err := os.MkdirTemp("", "vpdh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ctlSrv, err := ctl.Serve(sock, func() string {
		return "role=client tx_pkts=1 tx_bytes=100 rx_pkts=2 rx_bytes=200 dropped=0 handshakes=1"
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctlSrv.Close() })
	cfgPath := filepath.Join(dir, "client.yaml")
	if err := os.WriteFile(cfgPath, []byte(testClientYAML(sock)), 0o600); err != nil {
		t.Fatal(err)
	}
	path := history.PathForConfig(cfgPath)
	old := time.Now().Add(-30 * time.Minute).Unix()
	for i := 0; i < 3; i++ {
		if _, err := history.AppendIfStale(path, history.Sample{Time: old + int64(i*5), TxBytes: float64(i * 100), RxBytes: float64(i * 200)}, 0); err != nil {
			t.Fatal(err)
		}
	}
	ctrl, err := newDashboardController(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	res := ctrl.History(ctx, 60)
	if !res.Available || res.Path != path || res.RangeMinutes != 60 || len(res.Samples) != 4 {
		t.Fatalf("history result after fallback snapshot: %+v", res)
	}
	if last := res.Samples[len(res.Samples)-1]; last.TxBytes != 100 || last.RxBytes != 200 {
		t.Fatalf("fallback sample = %+v", last)
	}
	if st := ctrl.Status(ctx); !st.Connected {
		t.Fatalf("status not connected: %+v", st)
	}
	res = ctrl.History(ctx, 60)
	if len(res.Samples) != 4 {
		t.Fatalf("history changed unexpectedly: %+v", res.Samples)
	}
}

func TestDashboardControllerServerSessions(t *testing.T) {
	dir, err := os.MkdirTemp("", "vpds")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s.sock")
	ctlSrv, err := ctl.ServeCommands(sock,
		func() string { return "sessions=1 pending=0 handshakes=1 dropped=0 tx=0/0 rx=0/0" },
		nil,
		func(req string) (string, bool) {
			if req == "sessions" {
				return `[{"sid":3,"ip":"10.77.0.2","ip6":"fd00:77::2","key_fingerprint":"0123456789ab","remote_addr":"203.0.113.5:51000","connected_at":1700000000,"last_seen":1700000100,"tx_packets":5,"tx_bytes":500,"rx_packets":7,"rx_bytes":700,"dropped":0,"rekeys":1,"migrations":0,"batches_tx":2,"batches_rx":3,"client_key":"cHVibGlj"}]` + "\n", true
			}
			return "", false
		})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctlSrv.Close() })
	cfgPath := filepath.Join(dir, "server.yaml")
	if err := os.WriteFile(cfgPath, []byte(testServerYAML(sock)), 0o600); err != nil {
		t.Fatal(err)
	}
	ctrl, err := newDashboardController(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	res := ctrl.Sessions(context.Background())
	if !res.Available || len(res.Sessions) != 1 {
		t.Fatalf("sessions result: %+v", res)
	}
	s := res.Sessions[0]
	if s.SID != 3 || s.IP != "10.77.0.2" || s.KeyFingerprint != "0123456789ab" || s.TxBytes != 500 || s.RxBytes != 700 {
		t.Fatalf("unexpected session: %+v", s)
	}
	// Client profiles do not expose server sessions.
	cPath := filepath.Join(dir, "client.yaml")
	if err := os.WriteFile(cPath, []byte(testClientYAML(sock)), 0o600); err != nil {
		t.Fatal(err)
	}
	cc, err := newDashboardController(cPath)
	if err != nil {
		t.Fatal(err)
	}
	if cr := cc.Sessions(context.Background()); cr.Available || len(cr.Sessions) != 0 {
		t.Fatalf("client sessions result: %+v", cr)
	}
}

func TestDashboardControllerAlreadyConnectedAndDisconnect(t *testing.T) {
	dir, err := os.MkdirTemp("", "vpnd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	var ctlSrv *ctl.Server
	var srvMu sync.Mutex
	stopped := make(chan struct{}, 1)
	srv, err := ctl.Serve(sock, func() string { return "role=client tx_pkts=0" }, func() {
		srvMu.Lock()
		s := ctlSrv
		srvMu.Unlock()
		if s != nil {
			_ = s.Close()
		}
		select {
		case stopped <- struct{}{}:
		default:
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	srvMu.Lock()
	ctlSrv = srv
	srvMu.Unlock()
	t.Cleanup(func() {
		srvMu.Lock()
		s := ctlSrv
		srvMu.Unlock()
		if s != nil {
			_ = s.Close()
		}
	})

	cfgPath := filepath.Join(dir, "client.yaml")
	if err := os.WriteFile(cfgPath, []byte(testClientYAML(sock)), 0o600); err != nil {
		t.Fatal(err)
	}
	ctrl, err := newDashboardController(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Already connected: Connect is a no-op and must not spawn a daemon.
	if err := ctrl.Connect(ctx); err != nil {
		t.Fatalf("Connect on live ctl: %v", err)
	}
	if err := ctrl.Disconnect(ctx); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("ctl stop callback did not fire")
	}
	// Disconnecting again is idempotent.
	if err := ctrl.Disconnect(ctx); err != nil {
		t.Fatalf("second Disconnect: %v", err)
	}

	// Server role has no connect/disconnect actions.
	srvPath := filepath.Join(dir, "server.yaml")
	if err := os.WriteFile(srvPath, []byte(testServerYAML(sock)), 0o600); err != nil {
		t.Fatal(err)
	}
	sc, err := newDashboardController(srvPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.Connect(ctx); err == nil {
		t.Fatal("server Connect succeeded")
	}
	if err := sc.Disconnect(ctx); err == nil {
		t.Fatal("server Disconnect succeeded")
	}
}

func TestDashboardHTTPWithRealController(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "client.sock")
	ctlSrv, err := ctl.Serve(sock, func() string {
		return "role=client tx_pkts=1 tx_bytes=100 rx_pkts=2 rx_bytes=200 dropped=0 handshakes=1 rekeys=0 rtt=12.5ms loss=0"
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctlSrv.Close() })
	cfgPath := filepath.Join(dir, "client.yaml")
	if err := os.WriteFile(cfgPath, []byte(testClientYAML(sock)), 0o600); err != nil {
		t.Fatal(err)
	}
	ctrl, err := newDashboardController(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := webui.Start(webui.Options{Listen: "127.0.0.1:0", Controller: ctrl, Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	req, _ := http.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/api/status", nil)
	req.Header.Set(webui.TokenHeader, "tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var ov webui.Overview
	if err := json.Unmarshal(body, &ov); err != nil {
		t.Fatal(err)
	}
	if ov.Role != "client" || ov.ConfigPath != cfgPath || !ov.Status.Connected {
		t.Fatalf("overview = %+v", ov)
	}
	if ov.Status.Metrics.TxBytes != 100 || ov.Status.Metrics.RxBytes != 200 || ov.Status.Metrics.RTTMs != 12.5 {
		t.Fatalf("metrics = %+v", ov.Status.Metrics)
	}
}
