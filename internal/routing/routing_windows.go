//go:build windows

package routing

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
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

// netshSetMTU sets the interface MTU for both address families. The
// IPv4 subinterface command alone leaves the IPv6 interface MTU at its
// default (65535); IPv6 packets larger than the tunnel MTU are then
// dropped by the session MTU check and dual-stack browsers hang on
// IPv6. The IPv6 call is best effort: IPv6 may be disabled on the host.
func netshSetMTU(name string, mtu int) error {
	if err := run("netsh", "interface", "ipv4", "set", "subinterface",
		name, "mtu="+fmt.Sprint(mtu), "store=active"); err != nil {
		return err
	}
	_ = run("netsh", "interface", "ipv6", "set", "subinterface",
		name, "mtu="+fmt.Sprint(mtu), "store=active")
	return nil
}

// defaultGateway returns the active IPv4 default gateway and the index
// of the interface that carries it, ignoring the tunnel interface
// (tunnelIdx) and routes via the tunnel gateway (tunGW). route print
// lists interfaces by address, so map the address back to an index.
func defaultGateway(tunnelIdx int, tunGW string) (string, int, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", 0, err
	}
	out, err := exec.Command("route", "print", "-4", "0.0.0.0").Output()
	if err != nil {
		return "", 0, err
	}
	best := -1
	gw, bestIdx := "", 0
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
			continue
		}
		if fields[2] == tunGW {
			continue
		}
		idx, ok := interfaceIndexByAddr(ifaces, fields[3])
		if !ok || idx == tunnelIdx {
			continue
		}
		metric, err := strconv.Atoi(fields[4])
		if err != nil {
			continue
		}
		if best == -1 || metric < best {
			best, gw, bestIdx = metric, fields[2], idx
		}
	}
	if gw == "" || bestIdx == 0 {
		return "", 0, fmt.Errorf("routing: no default gateway found")
	}
	return gw, bestIdx, nil
}

// interfaceIndexByAddr maps an interface IP address (as printed by
// `route print`) to its interface index.
func interfaceIndexByAddr(ifaces []net.Interface, ip string) (int, bool) {
	addr := net.ParseIP(ip)
	if addr == nil {
		return 0, false
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if ok && ipnet.IP.Equal(addr) {
				return iface.Index, true
			}
		}
	}
	return 0, false
}

// resolveServerIPv4 resolves a server host:port host part (or literal
// IP) to IPv4 literals. route.exe does not resolve hostnames, and the
// generated client config usually carries a DNS name.
func resolveServerIPv4(host string) ([]string, error) {
	if ip := net.ParseIP(host); ip != nil {
		v4 := ip.To4()
		if v4 == nil {
			return nil, fmt.Errorf("routing: server %q has no IPv4 address", host)
		}
		return []string{v4.String()}, nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, v4.String())
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("routing: server %q has no IPv4 address", host)
	}
	return out, nil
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
	// Bind the default route to the tunnel interface explicitly by
	// index. `route add ... <gw> metric 5` without an interface binds
	// the route to whichever interface Windows picks for the gateway --
	// in practice the physical NIC, where it loses (metric 25+5) to
	// the physical default route (25) and carries no tunnel traffic.
	idx, err := interfaceIndexByName(name)
	if err != nil {
		// No index, no maintenance loop: fall back to the netsh form,
		// which binds by interface name and at least installs once.
		return run("netsh", "interface", "ip", "add", "route",
			"prefix=0.0.0.0/0", "interface="+name, "nexthop="+gw.String(), "metric=5")
	}

	// Pin every resolved server endpoint address to the physical
	// default gateway with an explicit interface and metric. Without
	// this, new connections to the server (including SSH to it) follow
	// the tunnel default route and loop back into the tunnel. The old
	// code passed the raw host part to route.exe, which does not
	// resolve DNS names, so for the generated config (server is a
	// DDNS name) the host route was silently never installed.
	var pinErr error
	host, _, err := net.SplitHostPort(serverAddr)
	if err != nil {
		host = serverAddr
	}
	physGW, physIdx, gerr := defaultGateway(idx, gw.String())
	if gerr != nil {
		pinErr = gerr
	} else if ips, rerr := resolveServerIPv4(host); rerr != nil {
		pinErr = rerr
	} else {
		for _, ip := range ips {
			_ = run("route", "delete", ip, "mask", "255.255.255.255")
			if err := run("route", "add", ip, "mask", "255.255.255.255", physGW, "metric", "1", "IF", strconv.Itoa(physIdx)); err != nil && pinErr == nil {
				pinErr = err
			}
		}
	}

	// Clear any stale failed neighbor entry for the gateway first:
	// a route added on top of an Unreachable neighbor is stillborn.
	deleteNeighbor(name, gw.String())
	if err := addTunnelDefaultRoute(gw.String(), idx); err != nil {
		return err
	}
	rememberTunnelRoute(gw.String(), idx)
	return pinErr
}

func deleteNeighbor(ifaceName, addr string) {
	_ = run("netsh", "interface", "ip", "delete", "neighbor", ifaceName, addr)
}

func addTunnelDefaultRoute(gw string, idx int) error {
	return run("route", "add", "0.0.0.0", "mask", "0.0.0.0", gw, "metric", "5", "IF", strconv.Itoa(idx))
}

func deleteTunnelDefaultRoute(gw string, idx int) {
	_ = run("route", "delete", "0.0.0.0", "mask", "0.0.0.0", gw, "IF", strconv.Itoa(idx))
}

func interfaceIndexByName(name string) (int, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0, err
	}
	return findInterfaceIndex(ifaces, name)
}

func findInterfaceIndex(ifaces []net.Interface, name string) (int, error) {
	for _, iface := range ifaces {
		if iface.Name == name {
			return iface.Index, nil
		}
	}
	return 0, fmt.Errorf("routing: interface %q not found", name)
}

// tunnelRouteState holds the current default-route parameters for the
// maintenance loop below.
var tunnelRouteState struct {
	sync.Mutex
	gw      string
	idx     int
	started bool
	stop    chan struct{}
}

func rememberTunnelRoute(gw string, idx int) {
	tunnelRouteState.Lock()
	tunnelRouteState.gw = gw
	tunnelRouteState.idx = idx
	var stop chan struct{}
	if !tunnelRouteState.started {
		stop = make(chan struct{})
		tunnelRouteState.stop = stop
		tunnelRouteState.started = true
	}
	tunnelRouteState.Unlock()
	if stop != nil {
		go tunnelRouteMaintenance(stop)
	}
}

// RemoveClientRouting removes the tunnel default routes before the adapter is
// closed. Windows normally drops routes bound to a removed Wintun adapter, but
// doing it explicitly keeps the physical default route in charge the instant
// the client stops (or the service is stopped/restarted) and stops the
// maintenance ticker from recreating the route during teardown.
func RemoveClientRouting(_ string) error {
	tunnelRouteState.Lock()
	gw, idx := tunnelRouteState.gw, tunnelRouteState.idx
	stop := tunnelRouteState.stop
	tunnelRouteState.gw = ""
	tunnelRouteState.idx = 0
	tunnelRouteState.started = false
	tunnelRouteState.stop = nil
	tunnelRouteState.Unlock()
	if stop != nil {
		close(stop)
	}
	if gw != "" && idx != 0 {
		deleteTunnelDefaultRoute(gw, idx)
	}
	return nil
}

// tunnelRouteMaintenance keeps the tunnel default route usable.
// Windows marks next-hop routes via Wintun interfaces Dead once the
// gateway neighbor is declared unreachable (observed 30-90s after
// creation): its reachability probes are ARP frames the L3 miniport
// drops, so no probe is ever answered (verified with a tcpdump on
// the server: zero probe packets arrive) and the route silently
// stops being selected, falling back to the physical default. A
// permanent neighbor entry does not help either — the adapter has no
// L2 address, so the entry stores an empty link-layer address and
// probing continues. Deleting only the neighbor does not revive the
// route (the route entry keeps its Dead state). What works, measured
// live, is recreating the ROUTE entry alone every 20s: a fresh entry
// is Alive immediately and stays so well past the tick, established
// flows survive the identical delete+add (milliseconds), and
// sustained 80+ Mbps downloads ran over it. Deleting the neighbor
// entry in the cycle instead breaks TCP: every recreation forces
// re-resolution, packets drop while the neighbor is Incomplete, and
// connects time out while ICMP still passes. Do not add neighbor
// deletion here.
//
// Note the on-link variant (no next hop) is NOT a fix either: Windows
// then resolves a neighbor per destination IP, every resolution
// fails the same way, and TCP blackholes while the route looks
// Alive. Do not "simplify" this back to on-link.
func tunnelRouteMaintenance(stop <-chan struct{}) {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		tunnelRouteState.Lock()
		gw, idx := tunnelRouteState.gw, tunnelRouteState.idx
		tunnelRouteState.Unlock()
		if gw == "" || idx == 0 {
			continue
		}
		deleteTunnelDefaultRoute(gw, idx)
		_ = addTunnelDefaultRoute(gw, idx)
	}
}

// SetupServerTUN6 is not used on Windows (the server is Linux-only).
func SetupServerTUN6(name string, addr net.IP, prefix int) error { return nil }

// SetupClientTUN6 assigns the client's IPv6 address and adds an IPv6 default
// route through the tunnel. A no-op when IPv6 is not assigned.
func SetupClientTUN6(name string, ip6, gw6 net.IP, prefix int) error {
	if ip6 == nil || gw6 == nil {
		return nil
	}
	// netsh ipv6 uses interface=/nexthop= parameter names; the
	// name=/next_hop= forms used previously were rejected with the
	// netsh usage text, so the IPv6 address and route were never
	// actually configured (errors only surfaced as a warning log).
	if err := run("netsh", "interface", "ipv6", "set", "address",
		"interface="+name, "address="+fmt.Sprintf("%s/%d", ip6.String(), prefix)); err != nil {
		return err
	}
	return run("netsh", "interface", "ipv6", "add", "route",
		"prefix=::/0", "interface="+name, "nexthop="+gw6.String(), "metric=5")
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
func SetupServerNAT(subnet, subnet6, outIf, tunIf string) error {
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
