package history

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseStatusClientAndServer(t *testing.T) {
	c := ParseStatus("role=client tx_pkts=10 tx_bytes=2048 rx_pkts=20 rx_bytes=4096 dropped=1 handshakes=2 reconnects=1 rekeys=3 rtt=83.5ms loss=0.5 batches_tx=4 batches_rx=5 migrations=2 ptb=6", "client")
	if !c.Connected || c.Time == 0 {
		t.Fatalf("client sample header: %+v", c)
	}
	if c.TxPackets != 10 || c.TxBytes != 2048 || c.RxPackets != 20 || c.RxBytes != 4096 ||
		c.Dropped != 1 || c.Handshakes != 2 || c.Reconnects != 1 || c.Rekeys != 3 ||
		c.RTTMs != 83.5 || c.LossPercent != 0.5 || c.BatchesTx != 4 || c.BatchesRx != 5 ||
		c.Migrations != 2 || c.PTB != 6 {
		t.Fatalf("client parse: %+v", c)
	}
	s := ParseStatus("sessions=2 pending=1 handshakes=7 dropped=3 tx=11/2200 rx=13/3300", "server")
	if s.Sessions != 2 || s.Pending != 1 || s.Handshakes != 7 || s.Dropped != 3 ||
		s.TxPackets != 11 || s.TxBytes != 2200 || s.RxPackets != 13 || s.RxBytes != 3300 {
		t.Fatalf("server parse: %+v", s)
	}
}

func TestAppendIfStaleAndReadDownsample(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.yaml.history.jsonl")
	base := time.Now().Add(-time.Hour).Unix()
	if ok, err := AppendIfStale(path, Sample{Time: base, TxBytes: 100, RxBytes: 200}, 5*time.Second); err != nil || !ok {
		t.Fatalf("first append: ok=%v err=%v", ok, err)
	}
	// Within the gap: skipped.
	if ok, err := AppendIfStale(path, Sample{Time: base + 2, TxBytes: 120, RxBytes: 220}, 5*time.Second); err != nil || ok {
		t.Fatalf("stale-gap append: ok=%v err=%v", ok, err)
	}
	for i := 1; i <= 20; i++ {
		ts := base + int64(i)*10
		if ok, err := AppendIfStale(path, Sample{Time: ts, TxBytes: float64(100 + i*100), RxBytes: float64(200 + i*200)}, 5*time.Second); err != nil || !ok {
			t.Fatalf("append %d: ok=%v err=%v", i, ok, err)
		}
	}
	if last, ok := LastTimestamp(path); !ok || last != base+200 {
		t.Fatalf("last timestamp = %d ok=%v, want %d", last, ok, base+200)
	}
	all, avail, err := Read(path, time.Now().Add(-2*time.Hour), 100)
	if err != nil || !avail || len(all) != 21 {
		t.Fatalf("read all: len=%d avail=%v err=%v", len(all), avail, err)
	}
	limited, avail, err := Read(path, time.Now().Add(-2*time.Hour), 5)
	if err != nil || !avail || len(limited) != 5 {
		t.Fatalf("read limited: len=%d avail=%v err=%v", len(limited), avail, err)
	}
	if limited[len(limited)-1].Time != base+200 {
		t.Fatalf("downsample lost final sample: %+v", limited[len(limited)-1])
	}
	recent, avail, err := Read(path, time.Unix(base+150, 0), 100)
	if err != nil || !avail || len(recent) != 6 {
		t.Fatalf("read recent: len=%d avail=%v err=%v", len(recent), avail, err)
	}
	// Missing file: unavailable, no error.
	if _, avail, err := Read(filepath.Join(dir, "missing"), time.Now(), 10); err != nil || avail {
		t.Fatalf("missing read: avail=%v err=%v", avail, err)
	}
}

func TestCompactDropsOldSamples(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yaml.history.jsonl")
	old := time.Now().Add(-72 * time.Hour).Unix()
	recent := time.Now().Add(-time.Minute).Unix()
	_, _ = AppendIfStale(path, Sample{Time: old, TxBytes: 1}, 0)
	_, _ = AppendIfStale(path, Sample{Time: recent, TxBytes: 2}, 0)
	if err := Compact(path, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	all, avail, err := Read(path, time.Unix(0, 0), 100)
	if err != nil || !avail || len(all) != 1 || all[0].Time != recent {
		t.Fatalf("after compact: %+v avail=%v err=%v", all, avail, err)
	}
	// Compacting a missing file is a no-op.
	if err := Compact(filepath.Join(dir, "missing"), time.Hour); err != nil {
		t.Fatalf("compact missing: %v", err)
	}
}

func TestRecorderWritesWhileRunning(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.yaml.history.jsonl")
	r := NewRecorder(path, "client", func() string {
		return "role=client tx_pkts=1 tx_bytes=100 rx_pkts=2 rx_bytes=200 dropped=0 handshakes=1"
	}, nil)
	r.interval = 15 * time.Millisecond
	r.compactEvery = time.Hour
	r.minGap = 0
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	time.Sleep(140 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("recorder did not stop")
	}
	all, avail, err := Read(path, time.Now().Add(-time.Minute), 1000)
	if err != nil || !avail || len(all) < 2 {
		t.Fatalf("recorded samples: len=%d avail=%v err=%v", len(all), avail, err)
	}
	if st, err := os.Stat(path); err != nil || st.IsDir() {
		t.Fatalf("stat history: %v", err)
	}
}
