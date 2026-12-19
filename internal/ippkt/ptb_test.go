package ippkt

import (
	"encoding/binary"
	"net"
	"testing"
)

func ip4Pkt(src, dst string, nextProto byte, payload []byte) []byte {
	pkt := make([]byte, 20+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = nextProto
	copy(pkt[12:16], net.ParseIP(src).To4())
	copy(pkt[16:20], net.ParseIP(dst).To4())
	copy(pkt[20:], payload)
	return pkt
}

func ip6Pkt(src, dst string, nextHeader byte, payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6] = nextHeader
	pkt[7] = 64
	copy(pkt[8:24], net.ParseIP(src).To16())
	copy(pkt[24:40], net.ParseIP(dst).To16())
	copy(pkt[40:], payload)
	return pkt
}

func TestPTBv4(t *testing.T) {
	orig := ip4Pkt("10.77.0.7", "8.8.8.8", 17, []byte("hello world payload"))
	router := net.ParseIP("10.77.0.1")
	out := PTB(orig, 1280, router)
	if out == nil {
		t.Fatal("expected IPv4 PTB")
	}
	if out[0]>>4 != 4 || out[9] != 1 {
		t.Fatalf("outer header: ver=%d proto=%d", out[0]>>4, out[9])
	}
	if !net.IP(out[12:16]).Equal(router.To4()) || !net.IP(out[16:20]).Equal(net.ParseIP("10.77.0.7").To4()) {
		t.Fatalf("outer addresses: %v > %v", net.IP(out[12:16]), net.IP(out[16:20]))
	}
	if checksum(out[:20]) != 0 {
		t.Fatal("bad IPv4 header checksum")
	}
	icmp := out[20:]
	if icmp[0] != 3 || icmp[1] != 4 {
		t.Fatalf("icmp type/code = %d/%d", icmp[0], icmp[1])
	}
	if got := binary.BigEndian.Uint16(icmp[6:8]); got != 1280 {
		t.Fatalf("next-hop MTU = %d, want 1280", got)
	}
	if checksum(icmp) != 0 {
		t.Fatal("bad ICMP checksum")
	}
	// Quotes original IP header + first 8 payload bytes (28 bytes) => 20+8+28.
	if len(out) != 20+8+28 {
		t.Fatalf("length = %d, want 56", len(out))
	}
	if string(icmp[8+20:]) != "hello wo" {
		t.Fatalf("quoted payload = %q", icmp[8+20:])
	}
}

func TestPTBv6(t *testing.T) {
	orig := ip6Pkt("fd00:77::7", "2001:4860:4860::8888", 17, []byte("payload"))
	router := net.ParseIP("fd00:77::1")
	out := PTB(orig, 1280, router)
	if out == nil {
		t.Fatal("expected IPv6 PTB")
	}
	if out[0]>>4 != 6 || out[6] != 58 {
		t.Fatalf("outer header: ver=%d next=%d", out[0]>>4, out[6])
	}
	if !net.IP(out[8:24]).Equal(router.To16()) || !net.IP(out[24:40]).Equal(net.ParseIP("fd00:77::7").To16()) {
		t.Fatal("wrong outer addresses")
	}
	icmp := out[40:]
	if icmp[0] != 2 || icmp[1] != 0 {
		t.Fatalf("icmp6 type/code = %d/%d", icmp[0], icmp[1])
	}
	if got := binary.BigEndian.Uint32(icmp[4:8]); got != 1280 {
		t.Fatalf("MTU = %d, want 1280", got)
	}
	// Verify ICMPv6 checksum over the pseudo-header + message is zero.
	pseudo := make([]byte, 40+len(icmp))
	copy(pseudo[0:16], out[8:24])
	copy(pseudo[16:32], out[24:40])
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(icmp)))
	pseudo[39] = 58
	copy(pseudo[40:], icmp)
	if checksum(pseudo) != 0 {
		t.Fatal("bad ICMPv6 checksum")
	}
	if len(out) != 40+8+len(orig) {
		t.Fatalf("length = %d, want %d", len(out), 48+len(orig))
	}
}

func TestPTBIgnoresErrorsAndGarbage(t *testing.T) {
	// An ICMP error must not trigger another error.
	icmpErr := ip4Pkt("10.77.0.1", "10.77.0.7", 1, []byte{3, 4, 0, 0, 0, 0, 5, 0})
	if got := PTB(icmpErr, 1280, net.ParseIP("10.77.0.1")); got != nil {
		t.Fatal("must not answer an ICMP error with another error")
	}
	icmp6Err := ip6Pkt("fd00:77::1", "fd00:77::7", 58, []byte{1, 0, 0, 0})
	if got := PTB(icmp6Err, 1280, net.ParseIP("fd00:77::1")); got != nil {
		t.Fatal("must not answer an ICMPv6 error with another error")
	}
	if got := PTB([]byte("short"), 1280, net.ParseIP("10.77.0.1")); got != nil {
		t.Fatal("malformed packet must produce nil")
	}
}
