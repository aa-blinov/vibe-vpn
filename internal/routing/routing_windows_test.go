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
