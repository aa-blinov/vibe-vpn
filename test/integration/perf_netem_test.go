package integration

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestPerfNetem is the lossy-network performance gate: a real TUN tunnel in a
// network namespace with tc netem delay (15 ms +/- 3 ms each way) and 1% loss
// each way on the veth path. It checks ICMP loss/latency and real HTTPS-less
// TCP throughput from the client namespace to a local host HTTP server over
// the encrypted tunnel. Gated: VPN_PERF_NETEM=1, root, tc/netem, curl.
func TestPerfNetem(t *testing.T) {
	if os.Getenv("VPN_PERF_NETEM") == "" {
		t.Skip("set VPN_PERF_NETEM=1 to run the netem performance gate")
	}
	mustHaveRoot(t)
	if _, err := exec.LookPath("tc"); err != nil {
		t.Skip("tc not found")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not found")
	}
	cleanup()
	t.Cleanup(cleanup)

	bin := buildBinary(t)
	spriv, spub := genKeys(t, bin)
	cpriv, _ := genKeys(t, bin)
	srvCfg := fmt.Sprintf(`server:
  listen: %s
  private_key: %s
  interface: %s
  subnet: %s
  nat: false
  stats_interval: 30
`, listenAddr, spriv, serverIf, tunSubnet)
	cliCfg := fmt.Sprintf(`client:
  server: %s
  private_key: %s
  server_public_key: %s
  mtu: 1280
  setup_routing: true
  keepalive_interval: 5
  stats_interval: 30
`, listenAddr, cpriv, spub)
	srvPath := filepath.Join(t.TempDir(), "server.yaml")
	cliPath := filepath.Join(t.TempDir(), "client.yaml")
	writeConfig(t, srvPath, srvCfg)
	writeConfig(t, cliPath, cliCfg)

	if err := runCmd("ip", "netns", "add", netnsName); err != nil {
		t.Fatalf("netns: %v", err)
	}
	if err := runCmd("ip", "link", "add", hostVeth, "type", "veth", "peer", "name", nsVeth); err != nil {
		t.Fatalf("veth: %v", err)
	}
	if err := runCmd("ip", "link", "set", nsVeth, "netns", netnsName); err != nil {
		t.Fatalf("move veth: %v", err)
	}
	if err := runCmd("ip", "addr", "add", lanServerIP+"/24", "dev", hostVeth); err != nil {
		t.Fatalf("host veth: %v", err)
	}
	if err := runCmd("ip", "link", "set", hostVeth, "up"); err != nil {
		t.Fatalf("host veth up: %v", err)
	}
	if err := runInNS(netnsName, "ip", "addr", "add", lanClientIP+"/24", "dev", nsVeth); err != nil {
		t.Fatalf("ns veth: %v", err)
	}
	if err := runInNS(netnsName, "ip", "link", "set", nsVeth, "up"); err != nil {
		t.Fatalf("ns veth up: %v", err)
	}
	if err := runInNS(netnsName, "ip", "link", "set", "lo", "up"); err != nil {
		t.Fatalf("ns lo: %v", err)
	}
	_ = runCmd("nft", "insert", "rule", "ip", "filter", "INPUT", "iifname", hostVeth, "accept")
	_ = runCmd("nft", "insert", "rule", "ip", "filter", "INPUT", "iifname", serverIf, "accept")
	_ = runCmd("nft", "insert", "rule", "ip", "filter", "INPUT", "ip", "protocol", "icmp", "accept")

	srv := exec.Command(bin, "server", "--config", srvPath, "--no-nat")
	srvOut, _ := os.Create(filepath.Join(t.TempDir(), "server.log"))
	defer srvOut.Close()
	srv.Stdout, srv.Stderr = srvOut, srvOut
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Process.Kill() }()

	cli := exec.Command("ip", "netns", "exec", netnsName, bin, "client", "--config", cliPath)
	cliOut, _ := os.Create(filepath.Join(t.TempDir(), "client.log"))
	defer cliOut.Close()
	cli.Stdout, cli.Stderr = cliOut, cliOut
	if err := cli.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Process.Kill() }()

	deadline := time.Now().Add(15 * time.Second)
	for {
		out, _ := exec.Command("ip", "netns", "exec", netnsName,
			"ip", "addr", "show", "dev", "vibe0").Output()
		if strings.Contains(string(out), "10.77.0.") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("tunnel never came up;\nclient log:\n%s\nserver log:\n%s",
				readLog(cliOut.Name()), readLog(srvOut.Name()))
		}
		time.Sleep(200 * time.Millisecond)
	}

	// A local HTTP server on the test host (10.88.0.1) serves a 2 MiB blob to
	// the client through the tunnel: request and response both traverse TUNs.
	blob := bytes.Repeat([]byte("netem-payload-"), 75000) // ~1.05 MB
	mux := http.NewServeMux()
	mux.HandleFunc("/blob", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(blob)))
		_, _ = w.Write(blob)
	})
	ln, err := net.Listen("tcp", net.JoinHostPort(lanServerIP, "0"))
	if err != nil {
		t.Fatalf("http listen: %v", err)
	}
	httpSrv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()
	defer func() { _ = httpSrv.Close() }()
	url := "http://" + ln.Addr().String() + "/blob"

	fetch := func(label string) float64 {
		t.Helper()
		out, err := runInNSOutput(netnsName, "curl", "-sS", "-m", "45", "--noproxy", "*", "-o", "/dev/null",
			"-w", "%{http_code} %{speed_download}", url)
		text := strings.TrimSpace(out)
		fields := strings.Fields(text)
		if err != nil || len(fields) < 2 || fields[0] != "200" {
			t.Fatalf("%s: curl failed: %v out=%q", label, err, text)
		}
		speed, perr := strconv.ParseFloat(fields[1], 64)
		if perr != nil {
			t.Fatalf("%s: bad speed %q: %v", label, fields[1], perr)
		}
		t.Logf("%s: http=200 speed=%.2f MB/s", label, speed/(1024*1024))
		return speed / (1024 * 1024)
	}

	// Baseline before netem: the path must work without artificial loss.
	baseMBps := fetch("baseline download")
	if baseMBps < 0.5 {
		t.Fatalf("baseline download gate failed: %.2f MB/s < 0.5 MB/s", baseMBps)
	}

	// Apply netem on both ends of the veth pair: ~30 ms RTT plus 2% combined
	// loss on the tunnel's UDP carrier traffic.
	if err := runCmd("tc", "qdisc", "replace", "dev", hostVeth, "root", "netem", "delay", "15ms", "3ms", "loss", "1%"); err != nil {
		t.Skipf("tc netem unavailable on host veth: %v", err)
	}
	if err := runInNS(netnsName, "tc", "qdisc", "replace", "dev", nsVeth, "root", "netem", "delay", "15ms", "3ms", "loss", "1%"); err != nil {
		_ = runCmd("tc", "qdisc", "del", "dev", hostVeth, "root")
		t.Skipf("tc netem unavailable in netns: %v", err)
	}
	t.Logf("netem active: delay 15ms+/-3ms loss 1%% each way on %s/%s", hostVeth, nsVeth)

	// ICMP through the lossy path: allow up to 20% loss and 150 ms average RTT
	// (30 ms configured delay plus processing and jitter headroom).
	pingOut, pingErr := runInNSOutput(netnsName, "ping", "-c", "30", "-i", "0.1", "-W", "3", "10.77.0.1")
	t.Logf("netem ping:\n%s", strings.TrimSpace(pingOut))
	if pingErr != nil && !strings.Contains(pingOut, "packet loss") {
		t.Fatalf("ping under netem failed: %v", pingErr)
	}
	lossRe := regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)% packet loss`)
	rttRe := regexp.MustCompile(`min/avg/max(?:/mdev)? = [0-9.]+/([0-9.]+)/`)
	lm := lossRe.FindStringSubmatch(pingOut)
	if len(lm) < 2 {
		t.Fatalf("cannot parse ping loss from: %q", pingOut)
	}
	loss, _ := strconv.ParseFloat(lm[1], 64)
	if loss > 20 {
		t.Fatalf("netem ping loss gate failed: %.1f%% > 20%%", loss)
	}
	if rm := rttRe.FindStringSubmatch(pingOut); len(rm) >= 2 {
		avgRTT, _ := strconv.ParseFloat(rm[1], 64)
		if avgRTT > 150 {
			t.Fatalf("netem ping RTT gate failed: %.1f ms > 150 ms", avgRTT)
		}
	} else {
		t.Fatalf("cannot parse ping RTT from: %q", pingOut)
	}

	// TCP throughput across a lossy, delayed path: 2% combined random loss
	// keeps a single flow useful but far below the baseline; 50 KB/s is a loose
	// floor that still catches collapse or blackholing.
	netemMBps := fetch("netem download")
	if netemMBps < 0.05 {
		t.Fatalf("netem TCP throughput gate failed: %.2f MB/s < 0.05 MB/s", netemMBps)
	}

	// The tunnel must still answer ping after the lossy transfer.
	if out, err := runInNSOutput(netnsName, "ping", "-c", "5", "-W", "3", "10.77.0.1"); err != nil {
		t.Fatalf("tunnel unhealthy after netem test: %v\n%s", err, out)
	}
}
