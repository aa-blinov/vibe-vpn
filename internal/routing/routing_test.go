//go:build linux

package routing

import (
	"strings"
	"testing"
)

func TestParseRouteGet(t *testing.T) {
	via, dev := parseRouteGet("10.0.0.5 via 172.17.0.1 dev eth0 src 10.0.0.2 uid 0")
	if via != "172.17.0.1" || dev != "eth0" {
		t.Fatalf("via=%q dev=%q", via, dev)
	}
	// On-link route: no via.
	via, dev = parseRouteGet("10.88.0.2 dev veth0 src 10.88.0.1 uid 0")
	if via != "" || dev != "veth0" {
		t.Fatalf("on-link: via=%q dev=%q", via, dev)
	}
	via, dev = parseRouteGet("")
	if via != "" || dev != "" {
		t.Fatalf("empty output: via=%q dev=%q", via, dev)
	}
}

func TestKillSwitchRuleset(t *testing.T) {
	rs := killSwitchRuleset("vibe0", []string{"203.0.113.1", "fd00:99::1", "garbage"})
	for _, want := range []string{
		"table inet vibe_ks",
		"policy drop",
		`oifname "lo" accept`,
		`oifname "vibe0" accept`,
		"ip daddr { 203.0.113.1 } accept",
		"ip6 daddr { fd00:99::1 } accept",
	} {
		if !strings.Contains(rs, want) {
			t.Fatalf("ruleset missing %q:\n%s", want, rs)
		}
	}
	if strings.Contains(rs, "garbage") {
		t.Fatalf("unparseable IP leaked into ruleset:\n%s", rs)
	}
}

func TestWithNameserver(t *testing.T) {
	in := "nameserver 8.8.8.8\nsearch lan\n"
	out := withNameserver(in, "10.77.0.1")
	if !strings.HasPrefix(out, "nameserver 10.77.0.1\n") {
		t.Fatalf("gateway not first: %q", out)
	}
	if again := withNameserver(out, "10.77.0.1"); again != out {
		t.Fatalf("not idempotent: %q", again)
	}
}
