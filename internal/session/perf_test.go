package session

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/aa-blinov/vibe-vpn/internal/framing"
	"github.com/aa-blinov/vibe-vpn/internal/protocol"
)

func perfGateEnabled() bool { return os.Getenv("VPN_PERF_GATE") != "" }

// TestPerfGateAEAD bounds per-frame AEAD regression. The working figure is
// ~4.7 µs per 1200-byte Seal+Open; the gate is deliberately loose so shared
// CI runners do not flake but a large regression still fails.
func TestPerfGateAEAD(t *testing.T) {
	if !perfGateEnabled() {
		t.Skip("set VPN_PERF_GATE=1 to run performance gates")
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("p"), 1200)
	tag := [4]byte{1, 2, 3, 4}
	const frames = 20000
	var sink []byte
	start := time.Now()
	for i := 0; i < frames; i++ {
		wire := framing.Seal(aead, tag, 4, uint32(i), payload, nil)
		inner, err := framing.OpenInto(aead, wire, sink)
		if err != nil {
			t.Fatalf("open frame %d: %v", i, err)
		}
		sink = inner[:0]
		framing.PutWire(wire)
	}
	elapsed := time.Since(start)
	nsPer := float64(elapsed.Nanoseconds()) / frames
	t.Logf("AEAD seal+open: %.2f µs/op (%.0f frames/s, %d-byte payload)", nsPer/1000, frames/elapsed.Seconds(), len(payload))
	if nsPer > 60_000 {
		t.Fatalf("AEAD perf gate failed: %.2f µs/op > 60 µs", nsPer/1000)
	}
}

// TestPerfGateSessionPipeline measures sustained client->server throughput
// over loopback UDP with fake TUNs: it sends packets without waiting for each
// reply and drains the server TUN concurrently. The gate is far below the
// documented ~110k packets/s so it catches order-of-magnitude regressions only.
func TestPerfGateSessionPipeline(t *testing.T) {
	if !perfGateEnabled() {
		t.Skip("set VPN_PERF_GATE=1 to run performance gates")
	}
	serverKP := testKeypair(t)
	srv := startServer(t, serverKP, testSubnet(t), 1280, nil)
	_, ctun, assigned := newTestClient(t, srv, testKeypair(t), serverKP.Public, ClientConfig{
		Keepalive: 60 * time.Second,
	})
	clientIP := waitAssigned(t, assigned)
	dst := net.ParseIP("8.8.8.8")
	pkt := ipv4(clientIP, dst, bytes.Repeat([]byte("x"), 100))

	var consumed atomic.Int64
	go func() {
		for range srv.tun.out {
			consumed.Add(1)
		}
	}()

	// Warm up the pipeline (handshake, first capability frames, goroutine
	// scheduling) before timing.
	const warmup = 200
	for i := 0; i < warmup; i++ {
		ctun.in <- pkt
	}
	warmupDeadline := time.Now().Add(3 * time.Second)
	for consumed.Load() < warmup {
		if time.Now().After(warmupDeadline) {
			t.Fatalf("warmup stalled at %d/%d packets", consumed.Load(), warmup)
		}
		time.Sleep(time.Millisecond)
	}

	const packets = 10000
	base := consumed.Load()
	start := time.Now()
	for i := 0; i < packets; i++ {
		ctun.in <- pkt
	}
	deadline := time.Now().Add(10 * time.Second)
	for consumed.Load()-base < packets {
		if time.Now().After(deadline) {
			t.Fatalf("pipeline stalled at %d/%d packets", consumed.Load()-base, packets)
		}
		time.Sleep(time.Millisecond)
	}
	elapsed := time.Since(start)
	pps := float64(packets) / elapsed.Seconds()
	mbps := pps * float64(len(pkt)) / (1024 * 1024)
	t.Logf("pipeline: %d packets in %v = %.0f pkt/s, %.2f MB/s (%d-byte packets)", packets, elapsed, pps, mbps, len(pkt))
	if pps < 5000 {
		t.Fatalf("pipeline perf gate failed: %.0f pkt/s < 5000 pkt/s", pps)
	}
}

// TestPerfGateFirstDatagramFlood hammers the stateless admission path with
// cookie-less handshake1 datagrams from several source IPs and verifies that
// every one is rejected without allocating an endpoint, pending slot or
// session, while keeping a minimum aggregate processing rate.
func TestPerfGateFirstDatagramFlood(t *testing.T) {
	if !perfGateEnabled() {
		t.Skip("set VPN_PERF_GATE=1 to run performance gates")
	}
	mgr, err := NewManager(ServerConfig{
		Subnet:           testSubnet(t),
		MTU:              1280,
		Keepalive:        time.Second,
		SessionTimeout:   5 * time.Second,
		HandshakeTimeout: 2 * time.Second,
		Log:              discardLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, handshake1Len)
	var replies atomic.Int64
	reply := func(b []byte) error {
		if len(b) != protocol.CookieChallengeLen {
			return fmt.Errorf("unexpected reply length %d", len(b))
		}
		replies.Add(1)
		return nil
	}

	const workers = 8
	const perWorker = 2500
	total := workers * perWorker
	start := time.Now()
	var wg sync.WaitGroup
	var admitted atomic.Int64
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			ip := net.ParseIP(fmt.Sprintf("198.51.100.%d", w+1))
			for i := 0; i < perWorker; i++ {
				if mgr.AdmitFirstDatagram(ip, data, reply) {
					admitted.Add(1)
				}
			}
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)
	rate := float64(total) / elapsed.Seconds()
	t.Logf("stateless cookie gate: %d datagrams in %v = %.0f/s, replies=%d", total, elapsed, rate, replies.Load())

	if admitted.Load() != 0 {
		t.Fatalf("admitted %d cookie-less datagrams", admitted.Load())
	}
	if replies.Load() != int64(total) {
		t.Fatalf("challenge replies = %d, want %d", replies.Load(), total)
	}
	if mgr.Pending() != 0 || mgr.Active() != 0 || mgr.Stats().Sessions.Load() != 0 {
		t.Fatalf("flood allocated state: pending=%d active=%d sessions=%d", mgr.Pending(), mgr.Active(), mgr.Stats().Sessions.Load())
	}
	mgr.mu.Lock()
	byIP := len(mgr.pendingByIP)
	mgr.mu.Unlock()
	if byIP != 0 {
		t.Fatalf("flood left %d pendingByIP entries", byIP)
	}
	if rate < 5000 {
		t.Fatalf("stateless cookie gate perf failed: %.0f/s < 5000/s", rate)
	}
}
