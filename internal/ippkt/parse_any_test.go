package ippkt

import (
	"encoding/binary"
	"net"
	"testing"
)

func ipv6(src, dst net.IP, payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6] = 59
	copy(pkt[8:24], src.To16())
	copy(pkt[24:40], dst.To16())
	copy(pkt[40:], payload)
	return pkt
}

func TestParseAnyIPv6(t *testing.T) {
	src := net.ParseIP("fd00:77::2")
	dst := net.ParseIP("fd00:99::1")
	h, ok := ParseAny(ipv6(src, dst, []byte("hi")))
	if !ok || h.Version != 6 {
		t.Fatalf("ok=%v version=%d", ok, h.Version)
	}
	if !h.Src.Equal(src) || !h.Dst.Equal(dst) {
		t.Fatalf("src=%v dst=%v", h.Src, h.Dst)
	}
	// IPv4-only Parse must reject v6.
	if _, ok := Parse(ipv6(src, dst, nil)); ok {
		t.Fatal("Parse (v4) accepted an IPv6 packet")
	}
	// Truncated v6 header rejected.
	if _, ok := ParseAny(ipv6(src, dst, nil)[:20]); ok {
		t.Fatal("truncated IPv6 packet accepted")
	}
	// Garbage version rejected.
	bad := ipv6(src, dst, nil)
	bad[0] = 0x50
	if _, ok := ParseAny(bad); ok {
		t.Fatal("version 5 accepted")
	}
}
