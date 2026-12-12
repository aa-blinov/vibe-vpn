// Package ippkt provides minimal IP header parsing for tunnel traffic.
// IPv4 and IPv6 (fixed 40-byte header, no extension-header walking) are
// supported; anything else is dropped.
package ippkt

import (
	"encoding/binary"
	"net"
)

// Header describes the IP fields we care about.
type Header struct {
	Src     net.IP
	Dst     net.IP
	Version int // 4 or 6
}

// Parse extracts the IPv4 header from a raw packet. It returns ok=false for
// anything that is not a sane IPv4 packet.
func Parse(pkt []byte) (Header, bool) {
	h, ok := ParseAny(pkt)
	if !ok || h.Version != 4 {
		return Header{}, false
	}
	return h, true
}

// ParseAny extracts the IPv4 or IPv6 header from a raw packet.
func ParseAny(pkt []byte) (Header, bool) {
	if len(pkt) < 1 {
		return Header{}, false
	}
	switch pkt[0] >> 4 {
	case 4:
		return parse4(pkt)
	case 6:
		return parse6(pkt)
	}
	return Header{}, false
}

func parse4(pkt []byte) (Header, bool) {
	if len(pkt) < 20 {
		return Header{}, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || ihl > len(pkt) {
		return Header{}, false
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl || totalLen > len(pkt) {
		return Header{}, false
	}
	return Header{
		Version: 4,
		Src:     net.IP(pkt[12:16]).To4(),
		Dst:     net.IP(pkt[16:20]).To4(),
	}, true
}

func parse6(pkt []byte) (Header, bool) {
	if len(pkt) < 40 {
		return Header{}, false
	}
	payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
	// payloadLen==0 with next-header==59 (no next header) is an empty packet;
	// jumbograms (0 with options) are left to the kernel — the tunnel MTU
	// check upstream already bounds packet size.
	if payloadLen > 0 && 40+payloadLen > len(pkt) {
		return Header{}, false
	}
	if payloadLen == 0 && len(pkt) > 40 {
		// Extension headers present but the payload length is unreliable;
		// accept only if the packet fits the fixed-header minimum.
		if pkt[6] != 59 {
			return Header{}, false
		}
	}
	return Header{
		Version: 6,
		Src:     append(net.IP(nil), pkt[8:24]...),
		Dst:     append(net.IP(nil), pkt[24:40]...),
	}, true
}
