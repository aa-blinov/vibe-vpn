//go:build windows

package routing

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
)

// run executes a command and returns any error.
func run(args ...string) error {
	cmd := exec.Command(args[0], args[1:]...) // #nosec G702 G204 -- fixed binaries (netsh/route) with config-derived arguments, mirroring routing_linux.go
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// netshSetAddr assigns a static address to an interface.
func netshSetAddr(name string, ip net.IP, mask net.IPMask) error {
	return run("netsh", "interface", "ip", "set", "address",
		"name="+name, "static", ip.String(), net.IP(mask).String())
}

// netshSetMTU sets the interface MTU.
func netshSetMTU(name string, mtu int) error {
	return run("netsh", "interface", "ipv4", "set", "subinterface",
		name, "mtu="+fmt.Sprint(mtu), "store=active")
}

// defaultGateway returns the active IPv4 default gateway.
func defaultGateway() (string, error) {
	out, err := exec.Command("route", "print", "0.0.0.0").Output()
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
			return fields[2], nil
		}
	}
	return "", fmt.Errorf("routing: no default gateway found")
}

// SetupServerTUN is not used on Windows (the server is Linux-only).
func SetupServerTUN(name string, addr net.IP, prefix int, mtu int) error {
	return nil
}

// SetupClientTUN assigns the client address, brings the interface up, pins the
// route to the VPN server via the current default gateway, and points the
// default route through the tunnel.
func SetupClientTUN(name string, clientIP net.IP, prefix int, gw net.IP, serverAddr string, mtu int) error {
	mask := net.CIDRMask(prefix, 32)
	if err := netshSetAddr(name, clientIP, mask); err != nil {
		return err
	}
	if mtu > 0 {
		if err := netshSetMTU(name, mtu); err != nil {
			return err
		}
	}
	host, _, err := net.SplitHostPort(serverAddr)
	if err != nil {
		host = serverAddr
	}
	if dev, err := defaultGateway(); err == nil && dev != "" {
		_ = run("route", "add", host, "mask", "255.255.255.255", dev)
	}
	// Bind the default route to the tunnel interface explicitly.
	// `route add ... <gw> metric 5` without an interface binds the
	// route to whichever interface Windows picks for the gateway --
	// in practice the physical NIC, where it loses (metric 25+5) to
	// the physical default route (25) and carries no tunnel traffic.
	return run("netsh", "interface", "ip", "add", "route",
		"prefix=0.0.0.0/0", "interface="+name, "nexthop="+gw.String(), "metric=5")
}

// SetupServerTUN6 is not used on Windows (the server is Linux-only).
func SetupServerTUN6(name string, addr net.IP, prefix int) error { return nil }

// SetupClientTUN6 assigns the client's IPv6 address and adds an IPv6 default
// route through the tunnel. A no-op when IPv6 is not assigned.
func SetupClientTUN6(name string, ip6, gw6 net.IP, prefix int) error {
	if ip6 == nil || gw6 == nil {
		return nil
	}
	if err := run("netsh", "interface", "ipv6", "set", "address",
		"name="+name, "address="+fmt.Sprintf("%s/%d", ip6.String(), prefix)); err != nil {
		return err
	}
	return run("netsh", "interface", "ipv6", "add", "route",
		"::/0", "name="+name, "next_hop="+gw6.String(), "metric=5")
}

// SetupClientDNS points the interface's DNS at the tunnel gateway.
func SetupClientDNS(name string, dnsIP net.IP) error {
	if dnsIP == nil {
		return nil
	}
	return run("netsh", "interface", "ip", "set", "dns",
		"name="+name, "static", dnsIP.String())
}

// EnableIPForward is a no-op on Windows clients.
func EnableIPForward() error { return nil }

// EnableIPForward6 is a no-op on Windows clients.
func EnableIPForward6() error { return nil }

// SetupServerNAT is not supported on Windows (the server is Linux-only).
func SetupServerNAT(subnet, outIf string) error {
	return nil
}

// ErrKillSwitchUnsupported is returned on Windows: a correct fail-closed
// kill-switch there needs a WFP callout/filter by tunnel interface, which
// netsh advfirewall cannot express (its allow rules match by address/program
// only, so a blockoutbound policy would also block traffic that legitimately
// exits via the Wintun adapter). Rather than silently pretending to protect,
// SetupKillSwitch reports unsupported and the caller logs and continues.
var ErrKillSwitchUnsupported = errors.New("routing: kill-switch not supported on Windows (needs a WFP filter driver)")

// SetupKillSwitch is unsupported on Windows (see ErrKillSwitchUnsupported).
func SetupKillSwitch(tunName string, serverIPs []string) error {
	return ErrKillSwitchUnsupported
}

// RemoveKillSwitch is a no-op on Windows (nothing was installed).
func RemoveKillSwitch() error { return nil }
