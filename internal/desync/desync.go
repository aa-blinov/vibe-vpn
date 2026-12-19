// Package desync integrates zapret-based DPI desynchronization into the
// client: it steers the tunnel's own TCP flow through a zapret binary
// (nfqws/nfqws2 on Linux via an nftables queue, winws/winws2 on Windows
// via WinDivert) so a passive DPI cannot recognize the connection, and
// tears everything down on Stop.
//
// Two zapret generations are supported. Legacy zapret1 is selected by
// DPIDesync/SplitPos/Fooling; zapret2 is selected by Strategy, a
// --lua-desync profile that additionally needs the lua files from
// LuaDir (zapret-lib.lua, zapret-antidpi.lua, optionally blobs.lua for
// fake/seqovl blob patterns). Strategy overrides the legacy fields.
//
// This is packet-level work that belongs to the client host (it needs
// root/Administrator and a zapret binary built from
// https://github.com/bol-van/zapret); the session layer is not involved.
package desync

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Config describes the desync policy for the tunnel's TCP flow.
type Config struct {
	Enabled   bool
	NFQWS     string // path to the zapret binary (nfqws/nfqws2 or winws/winws2)
	Queue     int    // NFQUEUE number, Linux zapret2/legacy only
	DPIDesync string // legacy zapret1: value for --dpi-desync (e.g. "split2", "fake")
	SplitPos  string // legacy zapret1: --dpi-desync-split-pos (e.g. "2")
	Fooling   string // legacy zapret1: --dpi-desync-fooling (e.g. "badseq")
	// Strategy is a zapret2 --lua-desync profile. When set it takes
	// precedence over the legacy zapret1 fields on both platforms.
	Strategy string
	// LuaDir holds the zapret2 lua files for Strategy. Required when
	// Strategy is set.
	LuaDir string
}

// Presets are zapret2 --lua-desync profiles worth trying against a real
// DPI, roughly in order of aggressiveness. The seqovl patterns name
// blobs from the operator's blobs.lua; :optional=1 makes a missing blob
// degrade to the zero pattern (or a skipped fake) instead of an error,
// so every preset is safe to try with a lua dir that has no blobs.lua.
// They are starting points for `vibe-vpn desync test`, not guarantees:
// DPI behaviour changes faster than any shipped list.
var Presets = []string{
	"multisplit:pos=1",
	"multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda:optional=1",
	"multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero",
	"fake:blob=tls_google:repeats=6:optional=1",
}

// ValidateStrategy rejects profiles that cannot be a single argv token
// or that smuggle extra flags. The strategy comes from the operator's
// own config file, so this is defence in depth, not a trust boundary.
func ValidateStrategy(s string) error {
	if s == "" {
		return errors.New("desync: empty strategy")
	}
	if strings.HasPrefix(s, "-") {
		return fmt.Errorf("desync: strategy %q must not start with '-'", s)
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return fmt.Errorf("desync: strategy %q contains whitespace", s)
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("_-.,:=+%@/", r):
		default:
			return fmt.Errorf("desync: strategy %q contains forbidden character %q", s, r)
		}
	}
	return nil
}

// Manager owns the platform steering (nftables rule on Linux, nothing
// extra on Windows where WinDivert does the steering) and the zapret
// process for one tunnel.
type Manager struct {
	cfg   Config
	dport int
	cmd   *exec.Cmd
}

// Start brings up the desync policy for outbound TCP to dport. It
// returns nil (and does nothing) when disabled.
func Start(cfg Config, dport int, log io.Writer) (*Manager, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if cfg.NFQWS == "" {
		return nil, errors.New("desync: nfqws binary path is required")
	}
	if cfg.Strategy != "" {
		if err := ValidateStrategy(cfg.Strategy); err != nil {
			return nil, err
		}
		if err := checkLuaDir(cfg.LuaDir); err != nil {
			return nil, err
		}
	}
	m := &Manager{cfg: cfg, dport: dport}
	if err := m.platformSetup(); err != nil {
		return nil, err
	}
	args, err := m.platformArgs()
	if err != nil {
		m.platformTeardown()
		return nil, err
	}
	cmd := exec.Command(m.cfg.NFQWS, args...) // #nosec G204 -- operator-configured binary
	if log != nil {
		cmd.Stdout = log
		cmd.Stderr = log
	}
	if err := cmd.Start(); err != nil {
		m.platformTeardown()
		return nil, fmt.Errorf("desync: start %s: %w", m.cfg.NFQWS, err)
	}
	m.cmd = cmd
	go cmd.Wait()
	return m, nil
}

// Stop kills the zapret process and removes any platform steering.
func (m *Manager) Stop() {
	if m == nil {
		return
	}
	if m.cmd != nil && m.cmd.Process != nil {
		_ = m.cmd.Process.Kill()
	}
	m.platformTeardown()
}

// checkLuaDir verifies the two lua files every zapret2 strategy needs.
// blobs.lua is optional: patterns referencing missing blobs degrade
// when the profile carries :optional=1.
func checkLuaDir(dir string) error {
	if dir == "" {
		return errors.New("desync: lua_dir is required for a zapret2 strategy (directory with zapret-lib.lua and zapret-antidpi.lua)")
	}
	for _, name := range []string{"zapret-lib.lua", "zapret-antidpi.lua"} {
		p := filepath.Join(dir, name)
		if _, err := os.Stat(p); err != nil {
			return fmt.Errorf("desync: lua file %s: %w", p, err)
		}
	}
	return nil
}

func hasBlobs(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "blobs.lua"))
	return err == nil
}

// luaInitArgs builds the --lua-init arguments in upstream order:
// blobs first (they only register patterns), then the library, then
// the strategy functions.
func luaInitArgs(dir string, blobs bool) []string {
	var args []string
	add := func(name string) {
		args = append(args, "--lua-init=@"+filepath.Join(dir, name))
	}
	if blobs {
		add("blobs.lua")
	}
	add("zapret-lib.lua")
	add("zapret-antidpi.lua")
	return args
}

// buildNFQWSArgs assembles the legacy zapret1 command line for Linux.
func buildNFQWSArgs(dport, queue int, dpidesync, splitPos, fooling string) []string {
	args := []string{
		"--filter-tcp=" + strconv.Itoa(dport),
		"--dpi-desync=" + dpidesync,
		"--qnum=" + strconv.Itoa(queue),
	}
	if splitPos != "" {
		args = append(args, "--dpi-desync-split-pos="+splitPos)
	}
	if fooling != "" {
		args = append(args, "--dpi-desync-fooling="+fooling)
	}
	return args
}

// buildZapret2LinuxArgs assembles the zapret2 (nfqws2) command line for
// Linux: packets arrive via the nftables NFQUEUE, so no WinDivert
// filters are needed.
func buildZapret2LinuxArgs(dport, queue int, luaDir, strategy string, blobs bool) []string {
	args := []string{
		"--filter-tcp=" + strconv.Itoa(dport),
		"--qnum=" + strconv.Itoa(queue),
	}
	args = append(args, luaInitArgs(luaDir, blobs)...)
	return append(args, "--lua-desync="+strategy)
}

// buildZapret2WindowsArgs assembles the zapret2 (winws2) command line:
// WinDivert intercepts outbound TCP to the tunnel port directly.
func buildZapret2WindowsArgs(dport int, luaDir, strategy string, blobs bool) []string {
	args := []string{
		"--wf-tcp-out=" + strconv.Itoa(dport),
		"--filter-tcp=" + strconv.Itoa(dport),
	}
	args = append(args, luaInitArgs(luaDir, blobs)...)
	return append(args, "--lua-desync="+strategy)
}

// buildLegacyWindowsArgs assembles the zapret1 (winws) command line for
// Windows. The flag names mirror nfqws on Linux; --wf-tcp-out selects
// the packets WinDivert hands over.
func buildLegacyWindowsArgs(dport int, dpidesync, splitPos, fooling string) []string {
	args := []string{
		"--wf-tcp-out=" + strconv.Itoa(dport),
		"--filter-tcp=" + strconv.Itoa(dport),
		"--dpi-desync=" + dpidesync,
	}
	if splitPos != "" {
		args = append(args, "--dpi-desync-split-pos="+splitPos)
	}
	if fooling != "" {
		args = append(args, "--dpi-desync-fooling="+fooling)
	}
	return args
}

// ModeLabel describes the active strategy for logging.
func (c Config) ModeLabel() string {
	if c.Strategy != "" {
		return "zapret2:" + c.Strategy
	}
	return c.DPIDesync
}
