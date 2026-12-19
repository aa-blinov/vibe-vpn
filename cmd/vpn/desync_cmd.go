package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/aa-blinov/vibe-vpn/internal/config"
	"github.com/aa-blinov/vibe-vpn/internal/desync"
)

// runDesync dispatches the desync subcommands. Only "test" exists: it
// answers the operational question a static strategy list cannot —
// which desync profile actually lets this client's ClientHello reach
// this server from this network right now.
func runDesync(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("desync: usage: vibe-vpn desync test -config client.yaml [flags]")
	}
	switch args[0] {
	case "test":
		return runDesyncTest(args[1:])
	default:
		return fmt.Errorf("desync: unknown subcommand %q (want: test)", args[0])
	}
}

// strategyList collects repeatable -strategy flags (comma-separated
// values are split too).
type strategyList []string

func (s *strategyList) String() string { return strings.Join(*s, ",") }

func (s *strategyList) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*s = append(*s, p)
		}
	}
	return nil
}

type desyncCandidate struct {
	label string
	cfg   desync.Config
}

// desyncCandidates builds the ordered list to try: explicit -strategy
// flags replace everything; otherwise the configured strategy (if any)
// goes first, then the built-in zapret2 presets, then the legacy
// zapret1 fields from the config as a final entry.
func desyncCandidates(base desync.Config, custom []string) []desyncCandidate {
	if len(custom) > 0 {
		out := make([]desyncCandidate, 0, len(custom))
		for _, s := range custom {
			c := base
			c.Strategy = s
			out = append(out, desyncCandidate{label: s, cfg: c})
		}
		return out
	}
	var out []desyncCandidate
	seen := map[string]bool{}
	add := func(label string, c desync.Config) {
		out = append(out, desyncCandidate{label: label, cfg: c})
	}
	if base.Strategy != "" {
		add("config:"+base.Strategy, base)
		seen[base.Strategy] = true
	}
	for _, p := range desync.Presets {
		if seen[p] {
			continue
		}
		c := base
		c.Strategy = p
		add(p, c)
	}
	// The legacy zapret1 entry is only meaningful when the config
	// actually carries legacy fields; with none set, --dpi-desync=
	// would be an empty, certainly-broken invocation.
	if base.DPIDesync != "" {
		legacy := base
		legacy.Strategy = ""
		legacy.LuaDir = ""
		add("legacy:"+legacy.ModeLabel(), legacy)
	}
	return out
}

// runDesyncTest starts the zapret binary once per candidate strategy
// and probes the configured server endpoint through it. The probe is a
// real TLS dial with the client's own ClientHello shape when a tls
// section is configured (that is the flight a SNI-filtering DPI kills),
// and a plain TCP connect otherwise. Needs root/Administrator: starting
// nfqws(nftables queue)/winws2(WinDivert) is privileged, exactly like
// running the client with desync enabled.
func runDesyncTest(args []string) error {
	fs := flag.NewFlagSet("desync test", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to client YAML configuration")
	binOverride := fs.String("nfqws", "", "override the zapret binary path from the config")
	luaOverride := fs.String("lua-dir", "", "override the zapret2 lua directory")
	timeoutS := fs.Int("timeout", 10, "probe timeout per strategy (seconds)")
	var strategies strategyList
	fs.Var(&strategies, "strategy", "zapret2 --lua-desync profile to try (repeatable/comma-separated; default: config strategy + presets + legacy)")
	_ = fs.Parse(args)
	if *cfgPath == "" {
		return fmt.Errorf("desync test: -config is required")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	cc := cfg.Client
	if cc == nil {
		return fmt.Errorf("desync test: config file has no client section")
	}
	if err := cc.Validate(); err != nil {
		return err
	}
	_, dportStr, err := net.SplitHostPort(cc.Server)
	if err != nil {
		return fmt.Errorf("desync test: server address: %w", err)
	}
	dport, err := strconv.Atoi(dportStr)
	if err != nil {
		return fmt.Errorf("desync test: server port: %w", err)
	}

	base := desync.Config{Enabled: true}
	if cc.Desync != nil {
		base.NFQWS = cc.Desync.NFQWS
		base.Queue = cc.Desync.Queue
		base.DPIDesync = cc.Desync.DPIDesync
		base.SplitPos = cc.Desync.SplitPos
		base.Fooling = cc.Desync.Fooling
		base.Strategy = cc.Desync.Strategy
		base.LuaDir = cc.Desync.LuaDir
	}
	if *binOverride != "" {
		base.NFQWS = *binOverride
	}
	if *luaOverride != "" {
		base.LuaDir = *luaOverride
	}
	if base.NFQWS == "" {
		base.NFQWS = platformDefaultDesyncBinary()
	}
	probe, err := probeDialer(cc)
	if err != nil {
		return fmt.Errorf("desync test: %w", err)
	}

	candidates := desyncCandidates(base, strategies)
	fmt.Printf("desync test: %d candidate(s) against %s (tcp/%d), binary %s\n",
		len(candidates), cc.Server, dport, base.NFQWS)
	anyOK := false
	for _, cand := range candidates {
		fmt.Printf("strategy %s ... ", cand.label)
		mgr, err := desync.Start(cand.cfg, dport, io.Discard)
		if err != nil {
			fmt.Printf("START-FAIL: %v\n", err)
			continue
		}
		ok, dur, perr := probeWithTimeout(probe, time.Duration(*timeoutS)*time.Second)
		mgr.Stop()
		// Give the kernel/WinDivert a moment to release the previous
		// steering before the next binary grabs the same port.
		time.Sleep(300 * time.Millisecond)
		if ok {
			anyOK = true
			fmt.Printf("OK (%s)\n", dur.Round(time.Millisecond))
		} else {
			fmt.Printf("FAIL (%s): %v\n", dur.Round(time.Millisecond), perr)
		}
	}
	if !anyOK {
		return fmt.Errorf("desync test: no strategy reached the server (check the binary path and lua_dir, and run as root/Administrator)")
	}
	fmt.Println("desync test: at least one strategy works; put it in the client config under desync.strategy")
	return nil
}

// probeDialer returns a function that attempts one connection to the
// configured server. With a tls section it performs a full TLS dial
// with the client's fingerprint/SNI/CA settings — the exact flight
// desync exists to protect. Without one it is a plain TCP connect,
// which still catches SYN-level interference.
func probeDialer(cc *config.Client) (func() error, error) {
	if cc.TLS != nil {
		dial, err := tlsDialer(cc, log.New(io.Discard, "", 0))
		if err != nil {
			return nil, err
		}
		return func() error {
			t, err := dial()
			if err != nil {
				return err
			}
			return t.Close()
		}, nil
	}
	return func() error {
		c, err := net.DialTimeout("tcp", cc.Server, 15*time.Second)
		if err != nil {
			return err
		}
		return c.Close()
	}, nil
}

func probeWithTimeout(probe func() error, timeout time.Duration) (bool, time.Duration, error) {
	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- probe() }()
	select {
	case err := <-done:
		if err != nil {
			return false, time.Since(start), err
		}
		return true, time.Since(start), nil
	case <-time.After(timeout):
		return false, time.Since(start), fmt.Errorf("probe timed out after %s (connection abandoned; it may still complete in the background)", timeout)
	}
}
