//go:build windows

package routing

import (
	"net"
	"testing"
)

func TestFindInterfaceIndex(t *testing.T) {
	ifaces := []net.Interface{
		{Name: "Ethernet 2", Index: 17},
		{Name: "vibe%d", Index: 50},
	}
	got, err := findInterfaceIndex(ifaces, "vibe%d")
	if err != nil || got != 50 {
		t.Fatalf("find vibe%%d: got %d, err %v", got, err)
	}
	if _, err := findInterfaceIndex(ifaces, "missing"); err == nil {
		t.Fatal("missing interface must error")
	}
}

func TestResolveServerIPv4Literal(t *testing.T) {
	ips, err := resolveServerIPv4("203.0.113.7")
	if err != nil || len(ips) != 1 || ips[0] != "203.0.113.7" {
		t.Fatalf("IPv4 literal: got %v err %v", ips, err)
	}
	if _, err := resolveServerIPv4("2001:db8::1"); err == nil {
		t.Fatal("IPv6-only literal must error for route.exe pinning")
	}
}
