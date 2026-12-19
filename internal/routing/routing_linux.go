//go:build linux

// Package routing configures host networking for the tunnel (TUN addresses,
// routes, IPv4 forwarding and nftables NAT). All operations are delegated to
// standard tools (ip, sysctl, nft) so the setup stays visible and easy to
// reproduce by hand. Every function is idempotent.
package routing

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
)

func run(args ...string) error {
	// #nosec G204 -- commands are fixed binaries (ip/nft/sysctl) with arguments
	// derived from the operator's own config, not from untrusted input.
	cmd := exec.Command(args[0], args[1:]...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// EnableIPForward turns on IPv4 forwarding for the host.
// RemoveClientRouting is a no-op on Linux: deleting the TUN interface drops
// its routes (and the kill-switch table is removed separately).
func RemoveClientRouting(_ string) error { return nil }

func EnableIPForward() error {
	return run("sysctl", "-w", "net.ipv4.ip_forward=1")
}

// SetupServerTUN assigns the subnet gateway address to the server's TUN
// interface, sets it up and configures the MTU.
func SetupServerTUN(name string, addr net.IP, prefix int, mtu int) error {
	ipnet := fmt.Sprintf("%s/%d", addr, prefix)
	if err := run("ip", "addr", "replace", ipnet, "dev", name); err != nil {
		return err
	}
	if err := run("ip", "link", "set", "dev", name, "up"); err != nil {
		return err
	}
	if mtu > 0 {
		if err := run("ip", "link", "set", "dev", name, "mtu", fmt.Sprint(mtu)); err != nil {
			return err
		}
	}
	return nil
}

// SetupClientTUN assigns the client address, brings the interface up and
// installs routing so the tunnel carries traffic without capturing the VPN's
// own UDP flow to the server.
func SetupClientTUN(name string, clientIP net.IP, prefix int, gw net.IP, serverAddr string, mtu int) error {
	if err := run("ip", "addr", "replace", fmt.Sprintf("%s/%d", clientIP, prefix), "dev", name); err != nil {
		return err
	}
	if err := run("ip", "link", "set", "dev", name, "up"); err != nil {
		return err
	}
	if mtu > 0 {
		if err := run("ip", "link", "set", "dev", name, "mtu", fmt.Sprint(mtu)); err != nil {
			return err
		}
	}
	// Pin the route to the VPN server so the tunnel does not route our own UDP
	// traffic into itself. Derive it from the current default route.
	host, _, err := net.SplitHostPort(serverAddr)
	if err != nil {
		host = serverAddr
	}
	via, dev, err := routeTo(host)
	if err != nil {
		return err
	}
	if via != "" {
		if err := run("ip", "route", "replace", host, "via", via); err != nil {
			return err
		}
	} else if dev != "" {
		if err := run("ip", "route", "replace", host, "dev", dev); err != nil {
			return err
		}
	}
	// Point default traffic into the tunnel.
	return run("ip", "route", "replace", "default", "via", gw.String(), "dev", name)
}

// EnableIPForward6 turns on IPv6 forwarding (best effort).
func EnableIPForward6() error {
	return run("sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
}

// SetupServerTUN6 assigns the IPv6 gateway address to the server's TUN.
func SetupServerTUN6(name string, addr net.IP, prefix int) error {
	if addr == nil {
		return nil
	}
	ipnet := fmt.Sprintf("%s/%d", addr.String(), prefix)
	if err := run("ip", "-6", "addr", "replace", ipnet, "dev", name); err != nil {
		return err
	}
	return run("ip", "link", "set", "dev", name, "up")
}

// SetupClientTUN6 assigns the client's IPv6 address and points the IPv6
// default route into the tunnel. A no-op when IPv6 is not assigned.
func SetupClientTUN6(name string, ip6, gw6 net.IP, prefix int) error {
	if ip6 == nil || gw6 == nil {
		return nil
	}
	if err := run("ip", "-6", "addr", "replace", fmt.Sprintf("%s/%d", ip6.String(), prefix), "dev", name); err != nil {
		return err
	}
	if err := run("ip", "link", "set", "dev", name, "up"); err != nil {
		return err
	}
	return run("ip", "-6", "route", "replace", "default", "via", gw6.String(), "dev", name)
}

// SetupClientDNS points the system resolver at the tunnel gateway, which the
// server answers DNS on (see internal/dnsproxy). On Linux this prepends a
// nameserver line to /etc/resolv.conf idempotently; the iface argument is
// unused and exists for symmetry with Windows.
func SetupClientDNS(_ string, dnsIP net.IP) error {
	if dnsIP == nil {
		return nil
	}
	const path = "/etc/resolv.conf"
	raw, err := os.ReadFile(path) // #nosec G304 -- fixed system path
	if err != nil {
		return err
	}
	out := withNameserver(string(raw), dnsIP.String())
	if out == string(raw) {
		return nil
	}
	return os.WriteFile(path, []byte(out), 0o644) // #nosec G306 G703 -- fixed system path /etc/resolv.conf; world-readable by convention
}

// withNameserver returns resolv.conf content with "nameserver <ip>" as the
// first nameserver line, unless it is already present.
func withNameserver(content, ip string) string {
	line := "nameserver " + ip
	for _, l := range strings.Split(content, "\n") {
		if strings.TrimSpace(l) == line {
			return content
		}
	}
	return line + "\n" + content
}

// ErrKillSwitchUnsupported is returned on platforms without a kill-switch
// implementation (see routing_windows.go).
var ErrKillSwitchUnsupported = fmt.Errorf("routing: kill-switch not supported on this platform")

// SetupKillSwitch installs a fail-closed nftables output policy: only
// loopback, the tunnel interface, and the VPN server's own addresses may be
// used for egress. Everything else is dropped, so traffic cannot leak via
// the physical interface while the tunnel is down or not yet established.
// Server IPs are destination IPs (v4 and/or v6) of the configured endpoints.
func SetupKillSwitch(tunName string, serverIPs []string) error {
	if tunName == "" {
		return fmt.Errorf("routing: kill-switch requires a tunnel interface name")
	}
	_ = exec.Command("nft", "delete", "table", "inet", "vibe_ks").Run()
	// #nosec G204 -- fixed nft binary; the ruleset is built from the operator's own config (interface name, resolved server IPs).
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(killSwitchRuleset(tunName, serverIPs))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft: %w", err)
	}
	return nil
}

// RemoveKillSwitch deletes the kill-switch table.
func RemoveKillSwitch() error {
	return run("nft", "delete", "table", "inet", "vibe_ks")
}

// killSwitchRuleset renders the nft program for the kill-switch. Pure, for
// testing. Server IPs are split into v4/v6 sets; an empty set omits its rule.
func killSwitchRuleset(tunName string, serverIPs []string) string {
	var v4, v6 []string
	for _, s := range serverIPs {
		ip := net.ParseIP(s)
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			v4 = append(v4, ip4.String())
		} else {
			v6 = append(v6, ip.String())
		}
	}
	var b strings.Builder
	b.WriteString("table inet vibe_ks {\n")
	b.WriteString("\tchain output {\n")
	b.WriteString("\t\ttype filter hook output priority 0; policy drop;\n")
	b.WriteString("\t\toifname \"lo\" accept\n")
	fmt.Fprintf(&b, "\t\toifname %q accept\n", tunName)
	if len(v4) > 0 {
		fmt.Fprintf(&b, "\t\tip daddr { %s } accept\n", strings.Join(v4, ", "))
	}
	if len(v6) > 0 {
		fmt.Fprintf(&b, "\t\tip6 daddr { %s } accept\n", strings.Join(v6, ", "))
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// routeTo resolves the next hop for a destination using "ip route get".
func routeTo(dst string) (via, dev string, err error) {
	out, err := exec.Command("ip", "route", "get", dst).Output() // #nosec G204 -- dst is the operator-configured server address
	if err != nil {
		return "", "", err
	}
	via, dev = parseRouteGet(string(out))
	return via, dev, nil
}

// parseRouteGet extracts the "via" and "dev" fields from `ip route get` output.
func parseRouteGet(out string) (via, dev string) {
	fields := strings.Fields(out)
	for i, f := range fields {
		if f == "via" && i+1 < len(fields) {
			via = fields[i+1]
		}
		if f == "dev" && i+1 < len(fields) {
			dev = fields[i+1]
		}
	}
	return via, dev
}

// SetupServerNAT installs masquerade so tunnel clients can reach the
// internet through the server's outbound interface, plus FORWARD
// accepts for the tunnel interface. The accepts matter on hosts whose
// default FORWARD policy is DROP (any Docker host: Docker installs
// iptables-nft chains with a drop policy, and a masquerade rule alone
// then blackholes client TCP while ICMP — accepted by Docker's own
// rules — still appears to work). It also allows tunnel DNS (UDP/53)
// into the local dnsproxy on hosts whose INPUT policy is DROP (UFW is
// a common default on VPS images; without the rule queries arrive on
// the TUN and are dropped before dnsproxy sees them). Rules are inserted
// at the head of their chains so they win over the host's policy.
// Idempotent: existing copies of the same rules are deleted first.
func SetupServerNAT(subnet, subnet6, outIf, tunIf string) error {
	const table = "vibe"
	// Drop the old chain to make the setup idempotent.
	_ = exec.Command("nft", "delete", "table", "ip", table).Run()
	// "flush" the chain inside the shell string is avoided by using an explicit
	// single nft invocation for the whole ruleset.
	rule := fmt.Sprintf(`
table ip %s {
	chain postrouting {
		type nat hook postrouting priority 100;
		ip saddr %s oifname %q masquerade
	}
}`, table, subnet, outIf)
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rule)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft: %w", err)
	}
	if err := setupForwardAccepts(tunIf); err != nil {
		return err
	}
	if err := setupTunnelDNSAccept(tunIf); err != nil {
		return err
	}
	if subnet6 != "" {
		if err := setupV6Masquerade(subnet6, outIf); err != nil {
			return err
		}
	}
	return nil
}

// setupForwardAccepts inserts tunnel forward accepts at the head of
// the FORWARD chain for both address families, replacing any copies
// left by a previous run.
func setupForwardAccepts(tunIf string) error {
	var firstErr error
	for _, ipt := range []string{"iptables", "ip6tables"} {
		deleteLike(ipt, nil, "FORWARD", "-i", tunIf, "-j", "ACCEPT")
		deleteLike(ipt, nil, "FORWARD", "-o", tunIf, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")
		if err := run(ipt, "-I", "FORWARD", "1", "-i", tunIf, "-j", "ACCEPT"); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := run(ipt, "-I", "FORWARD", "2", "-o", tunIf, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// setupTunnelDNSAccept lets DNS queries arriving from tunnel clients
// reach the local dnsproxy (UDP/53) even when the host's INPUT policy
// is DROP, as with UFW's default deny incoming.
func setupTunnelDNSAccept(tunIf string) error {
	var firstErr error
	for _, ipt := range []string{"iptables", "ip6tables"} {
		spec := []string{"-i", tunIf, "-p", "udp", "--dport", "53", "-j", "ACCEPT"}
		deleteLike(ipt, nil, "INPUT", spec...)
		args := append([]string{ipt, "-I", "INPUT", "1"}, spec...)
		if err := run(args...); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func setupV6Masquerade(subnet6, outIf string) error {
	spec := []string{"-s", subnet6, "-o", outIf, "-j", "MASQUERADE"}
	deleteLike("ip6tables", []string{"-t", "nat"}, "POSTROUTING", spec...)
	args := append([]string{"ip6tables", "-t", "nat", "-I", "POSTROUTING", "1"}, spec...)
	err := run(args...)
	if err != nil {
		return fmt.Errorf("ip6tables nat masquerade: %w", err)
	}
	return nil
}

// deleteLike repeatedly deletes identical rules (bounded) so inserts
// stay idempotent across restarts. The chain name is part of the -D
// syntax (iptables -D <CHAIN> <spec>); omitting it made every delete
// fail and duplicate rules accumulated across restarts.
func deleteLike(ipt string, tableFlag []string, chain string, spec ...string) {
	for i := 0; i < 4; i++ {
		args := append([]string{ipt}, tableFlag...)
		args = append(args, "-D", chain)
		args = append(args, spec...)
		if err := run(args...); err != nil {
			return
		}
	}
}
