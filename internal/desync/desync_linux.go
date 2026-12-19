//go:build linux

package desync

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

const table = "vibe-desync"

// platformSetup installs the nftables OUTPUT queue rule that steers the
// tunnel's TCP flow to the zapret process. Idempotent: the table is
// recreated so a crashed previous run cannot leave a stale rule.
func (m *Manager) platformSetup() error {
	nft := func(args ...string) error {
		// #nosec G204 -- fixed "nft" binary with config-derived arguments.
		cmd := exec.Command("nft", args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	_ = exec.Command("nft", "delete", "table", "inet", table).Run()
	if err := nft("add", "table", "inet", table); err != nil {
		return err
	}
	if err := nft("add", "chain", "inet", table, "out", "{ type filter hook output priority 0; }"); err != nil {
		return err
	}
	return nft("add", "rule", "inet", table, "out",
		"tcp", "dport", strconv.Itoa(m.dport),
		"queue", "num", strconv.Itoa(m.cfg.Queue))
}

func (m *Manager) platformTeardown() {
	_ = exec.Command("nft", "delete", "table", "inet", table).Run()
}

func (m *Manager) platformArgs() ([]string, error) {
	if m.cfg.Strategy != "" {
		return buildZapret2LinuxArgs(m.dport, m.cfg.Queue, m.cfg.LuaDir, m.cfg.Strategy, hasBlobs(m.cfg.LuaDir)), nil
	}
	return buildNFQWSArgs(m.dport, m.cfg.Queue, m.cfg.DPIDesync, m.cfg.SplitPos, m.cfg.Fooling), nil
}
