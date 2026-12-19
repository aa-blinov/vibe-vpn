package main

import (
	"path/filepath"
	"testing"

	"github.com/aa-blinov/vibe-vpn/internal/desync"
)

func TestPlatformDefaultDesyncBinaryFor(t *testing.T) {
	if got := platformDefaultDesyncBinaryFor("windows"); got != "winws2.exe" {
		t.Fatalf("windows default: got %q", got)
	}
	if got := platformDefaultDesyncBinaryFor("linux"); got != "/usr/local/bin/nfqws" {
		t.Fatalf("linux default: got %q", got)
	}
}

func TestDefaultLuaDir(t *testing.T) {
	cases := []struct{ bin, want string }{
		{filepath.Join("zapret", "bin", "winws2.exe"), filepath.Join("zapret", "lua")},
		{filepath.Join("zapret", "winws2.exe"), filepath.Join("zapret", "lua")},
		{"winws2.exe", "lua"},
		// A binary in a bin/ directory looks for lua/ next to that
		// directory (the zapret-discord-youtube layout), not inside it.
		{filepath.Join("usr", "local", "bin", "nfqws2"), filepath.Join("usr", "local", "lua")},
	}
	for _, tc := range cases {
		if got := defaultLuaDir(tc.bin); got != tc.want {
			t.Errorf("defaultLuaDir(%q) = %q, want %q", tc.bin, got, tc.want)
		}
	}
}

func TestGeneratedDesync(t *testing.T) {
	win := generatedDesync("windows", filepath.Join("zapret", "bin", "winws2.exe"))
	if win == nil || !win.Enabled || win.Strategy != "multisplit:pos=1" {
		t.Fatalf("windows generated desync: %+v", win)
	}
	if want := filepath.Join("zapret", "lua"); win.LuaDir != want {
		t.Fatalf("windows lua dir: got %q want %q", win.LuaDir, want)
	}
	lin := generatedDesync("linux", "/usr/local/bin/nfqws")
	if lin == nil || lin.Strategy != "" || lin.DPIDesync != "split2" || lin.SplitPos != "2" {
		t.Fatalf("linux generated desync must stay legacy: %+v", lin)
	}
}

func TestServiceBinPathAndName(t *testing.T) {
	got := serviceBinPath(`C:\Program Files\vibe-vpn\vibe-vpn.exe`, `E:\cfg dir\client.yaml`)
	want := `"C:\Program Files\vibe-vpn\vibe-vpn.exe" client --config "E:\cfg dir\client.yaml"`
	if got != want {
		t.Fatalf("binPath:\n got %s\nwant %s", got, want)
	}
	for _, ok := range []string{"vibe-vpn", "vibe_vpn2", "VIBE-1"} {
		if !validServiceName(ok) {
			t.Errorf("service name %q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "vi be", "a/b", "x;rm", "-lead"} {
		if validServiceName(bad) {
			t.Errorf("service name %q should be invalid", bad)
		}
	}
}

func TestDesyncCandidates(t *testing.T) {
	base := desync.Config{Enabled: true, NFQWS: "winws2.exe", DPIDesync: "split2", SplitPos: "2"}

	// Custom strategies replace the whole list.
	custom := desyncCandidates(base, []string{"fake:blob=x:repeats=2"})
	if len(custom) != 1 || custom[0].cfg.Strategy != "fake:blob=x:repeats=2" {
		t.Fatalf("custom candidates: %+v", custom)
	}

	// Default: presets then the legacy entry last.
	def := desyncCandidates(base, nil)
	if len(def) != len(desync.Presets)+1 {
		t.Fatalf("default candidates count: got %d want %d", len(def), len(desync.Presets)+1)
	}
	for i, p := range desync.Presets {
		if def[i].cfg.Strategy != p {
			t.Fatalf("candidate %d: got %q want preset %q", i, def[i].cfg.Strategy, p)
		}
	}
	last := def[len(def)-1]
	if last.cfg.Strategy != "" || last.cfg.DPIDesync != "split2" {
		t.Fatalf("legacy entry must be last with legacy fields: %+v", last.cfg)
	}

	// A configured strategy goes first and is not duplicated.
	withCfg := base
	withCfg.Strategy = desync.Presets[1]
	got := desyncCandidates(withCfg, nil)
	if got[0].cfg.Strategy != desync.Presets[1] || got[0].label != "config:"+desync.Presets[1] {
		t.Fatalf("config strategy must be first: %+v", got[0])
	}
	count := 0
	for _, c := range got {
		if c.cfg.Strategy == desync.Presets[1] {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("configured preset duplicated: %d occurrences", count)
	}
}
