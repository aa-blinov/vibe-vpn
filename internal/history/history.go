// Package history persistently records periodic status snapshots for the local
// dashboard so the throughput chart survives page reloads and restarts.
package history

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultInterval is how often the daemon/dashboard records a snapshot.
	DefaultInterval = 5 * time.Second
	// DefaultRetention bounds the JSONL file on disk.
	DefaultRetention = 24 * time.Hour
	// DefaultMaxPoints is the default chart resolution returned by Read.
	DefaultMaxPoints = 360
)

// Sample is one normalized status snapshot. Byte and packet counters are
// cumulative daemon counters; the dashboard derives per-second rates from
// consecutive samples (and treats backwards jumps as daemon restarts).
type Sample struct {
	Time        int64   `json:"t"`
	Connected   bool    `json:"connected,omitempty"`
	TxBytes     float64 `json:"tx_bytes"`
	RxBytes     float64 `json:"rx_bytes"`
	TxPackets   float64 `json:"tx_packets,omitempty"`
	RxPackets   float64 `json:"rx_packets,omitempty"`
	RTTMs       float64 `json:"rtt_ms,omitempty"`
	LossPercent float64 `json:"loss_percent,omitempty"`
	Dropped     float64 `json:"dropped,omitempty"`
	Handshakes  float64 `json:"handshakes,omitempty"`
	Reconnects  float64 `json:"reconnects,omitempty"`
	Rekeys      float64 `json:"rekeys,omitempty"`
	Migrations  float64 `json:"migrations,omitempty"`
	BatchesTx   float64 `json:"batches_tx,omitempty"`
	BatchesRx   float64 `json:"batches_rx,omitempty"`
	PTB         float64 `json:"ptb,omitempty"`
	Sessions    float64 `json:"sessions,omitempty"`
	Pending     float64 `json:"pending,omitempty"`
}

// PathForConfig returns the history file kept next to the configuration file.
func PathForConfig(cfgPath string) string {
	return cfgPath + ".history.jsonl"
}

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

// ParseStatus converts a ctl status line into a Sample. role is "client" or
// "server"; the server line uses the compact tx=pkts/bytes form.
func ParseStatus(raw, role string) Sample {
	s := Sample{Time: time.Now().Unix(), Connected: true}
	fields := parseStatusFields(raw)
	if role == "server" {
		if pkts, bytes, ok := parsePair(fields["tx"]); ok {
			s.TxPackets, s.TxBytes = pkts, bytes
		}
		if pkts, bytes, ok := parsePair(fields["rx"]); ok {
			s.RxPackets, s.RxBytes = pkts, bytes
		}
		s.Sessions = statusFloat(fields, "sessions")
		s.Pending = statusFloat(fields, "pending")
		s.Handshakes = statusFloat(fields, "handshakes")
		s.Dropped = statusFloat(fields, "dropped")
		return s
	}
	s.TxPackets = statusFloat(fields, "tx_pkts")
	s.TxBytes = statusFloat(fields, "tx_bytes")
	s.RxPackets = statusFloat(fields, "rx_pkts")
	s.RxBytes = statusFloat(fields, "rx_bytes")
	s.RTTMs = statusFloat(fields, "rtt")
	s.LossPercent = statusFloat(fields, "loss")
	s.Dropped = statusFloat(fields, "dropped")
	s.Handshakes = statusFloat(fields, "handshakes")
	s.Reconnects = statusFloat(fields, "reconnects")
	s.Rekeys = statusFloat(fields, "rekeys")
	s.Migrations = statusFloat(fields, "migrations")
	s.BatchesTx = statusFloat(fields, "batches_tx")
	s.BatchesRx = statusFloat(fields, "batches_rx")
	s.PTB = statusFloat(fields, "ptb")
	s.Sessions = statusFloat(fields, "sessions")
	s.Pending = statusFloat(fields, "pending")
	return s
}

var appendMu sync.Mutex

// LastTimestamp returns the timestamp of the last valid sample in path.
func LastTimestamp(path string) (int64, bool) {
	f, err := os.Open(path) // #nosec G304 -- path is derived from the operator config
	if err != nil {
		return 0, false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() || st.Size() == 0 {
		return 0, false
	}
	const tail = 8192
	start := int64(0)
	if st.Size() > tail {
		start = st.Size() - tail
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return 0, false
	}
	data, err := io.ReadAll(io.LimitReader(f, tail))
	if err != nil {
		return 0, false
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var s Sample
		if json.Unmarshal([]byte(line), &s) == nil && s.Time > 0 {
			return s.Time, true
		}
	}
	return 0, false
}

// AppendIfStale appends sample as one JSON line when the file has no sample
// within minGap of sample.Time. It returns true when a line was written.
func AppendIfStale(path string, sample Sample, minGap time.Duration) (bool, error) {
	appendMu.Lock()
	defer appendMu.Unlock()
	if sample.Time <= 0 {
		sample.Time = time.Now().Unix()
	}
	if minGap > 0 {
		if last, ok := LastTimestamp(path); ok && sample.Time-last < int64(minGap/time.Second) {
			return false, nil
		}
	}
	data, err := json.Marshal(sample)
	if err != nil {
		return false, err
	}
	// #nosec G304 -- path is derived from the operator config
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return false, err
	}
	_, werr := f.Write(append(data, '\n'))
	cerr := f.Close()
	if werr != nil {
		return false, werr
	}
	if cerr != nil {
		return false, cerr
	}
	return true, nil
}

// Read returns samples at or after since. When more than maxPoints are
// present, it keeps the last sample of each equal bucket, preserving the final
// sample, so the chart stays bounded while rates remain averages over buckets.
func Read(path string, since time.Time, maxPoints int) ([]Sample, bool, error) {
	f, err := os.Open(path) // #nosec G304 -- path is derived from the operator config
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer f.Close()
	cutoff := since.Unix()
	var samples []Sample
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var s Sample
		if json.Unmarshal([]byte(line), &s) != nil || s.Time <= 0 {
			continue
		}
		if s.Time < cutoff {
			continue
		}
		samples = append(samples, s)
	}
	if err := sc.Err(); err != nil {
		return nil, true, err
	}
	if maxPoints > 0 && len(samples) > maxPoints {
		step := (len(samples) + maxPoints - 1) / maxPoints
		out := make([]Sample, 0, maxPoints)
		for i := 0; i < len(samples); i += step {
			end := i + step
			if end > len(samples) {
				end = len(samples)
			}
			out = append(out, samples[end-1])
		}
		samples = out
	}
	return samples, true, nil
}

// Compact rewrites path keeping only samples newer than retention. The
// replacement is atomic so a concurrently reading dashboard sees either the
// old or the new file.
func Compact(path string, retention time.Duration) error {
	if retention <= 0 {
		retention = DefaultRetention
	}
	data, err := os.ReadFile(path) // #nosec G304 -- path is derived from the operator config
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	cutoff := time.Now().Add(-retention).Unix()
	var kept []string
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var s Sample
		if json.Unmarshal([]byte(line), &s) != nil || s.Time < cutoff {
			continue
		}
		kept = append(kept, line)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".vibe-history-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil && !errors.Is(err, os.ErrPermission) {
		_ = tmp.Close()
		return err
	}
	for _, line := range kept {
		if _, err := fmt.Fprintln(tmp, line); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// Recorder periodically appends status snapshots to a history file. It is
// started by the client and server daemons so history accumulates even while
// the dashboard is closed.
type Recorder struct {
	path         string
	role         string
	status       func() string
	interval     time.Duration
	retention    time.Duration
	compactEvery time.Duration
	minGap       time.Duration
	logf         func(string, ...any)
	lastErrLog   time.Time
}

// NewRecorder builds a Recorder. logf may be nil.
func NewRecorder(path, role string, status func() string, logf func(string, ...any)) *Recorder {
	return &Recorder{
		path:         path,
		role:         role,
		status:       status,
		interval:     DefaultInterval,
		retention:    DefaultRetention,
		compactEvery: time.Hour,
		minGap:       time.Second,
		logf:         logf,
	}
}

func (r *Recorder) logError(err error) {
	if r.logf == nil || err == nil {
		return
	}
	now := time.Now()
	if r.lastErrLog.IsZero() || now.Sub(r.lastErrLog) > 5*time.Minute {
		r.lastErrLog = now
		r.logf("history: %v", err)
	}
}

func (r *Recorder) record() {
	if r.status == nil {
		return
	}
	s := ParseStatus(r.status(), r.role)
	if _, err := AppendIfStale(r.path, s, r.minGap); err != nil {
		r.logError(err)
	}
}

// Run records an initial sample, then every interval until ctx is cancelled,
// and compacts the file once per compactEvery. It returns when ctx ends.
func (r *Recorder) Run(ctx context.Context) {
	if r.interval <= 0 {
		r.interval = DefaultInterval
	}
	if r.compactEvery <= 0 {
		r.compactEvery = time.Hour
	}
	_ = Compact(r.path, r.retention)
	r.record()
	tick := time.NewTicker(r.interval)
	defer tick.Stop()
	compactTick := time.NewTicker(r.compactEvery)
	defer compactTick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			r.record()
		case <-compactTick.C:
			if err := Compact(r.path, r.retention); err != nil {
				r.logError(err)
			}
		}
	}
}
