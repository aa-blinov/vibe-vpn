package ippkt

import (
	"encoding/binary"
	"net"
)

// PTB builds an ICMP Fragmentation Needed (IPv4 type 3 code 4, with the
// next-hop MTU) or ICMPv6 Packet Too Big (type 2 code 0, with the MTU)
// error quoting the offending packet, addressed to its source from router.
// It returns nil when the input is not a valid unicast IP packet, is
// itself an ICMP error (to avoid error storms), or router is unusable.
func PTB(original []byte, mtu int, router net.IP) []byte {
	h, ok := ParseAny(original)
	if !ok || mtu <= 0 || mtu > 65535 || isICMPError(original) {
		return nil
	}
	if h.Version == 4 {
		return ptb4(original, h, mtu, router)
	}
	return ptb6(original, h, mtu, router)
}

// isICMPError reports whether original is an ICMP/ICMPv6 error message
// (RFC 1812/4443: do not send an error about an error).
func isICMPError(pkt []byte) bool {
	if len(pkt) < 1 {
		return false
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 21 || pkt[9] != 1 {
			return false
		}
		switch pkt[20] {
		case 3, 4, 5, 11, 12:
			return true
		}
	case 6:
		if len(pkt) < 41 || pkt[6] != 58 {
			return false
		}
		return pkt[40] < 128
	}
	return false
}

func ptb4(original []byte, h Header, mtu int, router net.IP) []byte {
	src := router.To4()
	if src == nil {
		src = h.Dst.To4()
	}
	dst := h.Src.To4()
	if src == nil || dst == nil {
		return nil
	}
	// ICMP quotes the original IP header plus the first 8 payload bytes.
	ihl := int(original[0]&0x0f) * 4
	keep := ihl + 8
	if keep > len(original) {
		keep = len(original)
	}
	icmp := make([]byte, 8+keep)
	icmp[0] = 3                                        // Destination Unreachable
	icmp[1] = 4                                        // Fragmentation Needed and DF set
	binary.BigEndian.PutUint16(icmp[6:8], uint16(mtu)) // #nosec G115 -- mtu bounded <= 65535 above
	copy(icmp[8:], original[:keep])
	binary.BigEndian.PutUint16(icmp[2:4], checksum(icmp))

	total := 20 + len(icmp)
	out := make([]byte, total)
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:4], uint16(total)) // #nosec G115 -- total <= 20+8+60+8
	out[8] = 64
	out[9] = 1 // ICMP
	copy(out[12:16], src)
	copy(out[16:20], dst)
	binary.BigEndian.PutUint16(out[10:12], checksum(out[:20]))
	copy(out[20:], icmp)
	return out
}

func ptb6(original []byte, h Header, mtu int, router net.IP) []byte {
	src := router.To16()
	if src == nil || router.To4() != nil {
		src = h.Dst.To16()
	}
	dst := h.Src.To16()
	if src == nil || dst == nil {
		return nil
	}
	// ICMPv6 errors must fit the IPv6 minimum MTU (1280) when possible.
	keep := len(original)
	if max := 1280 - 40 - 8; keep > max {
		keep = max
	}
	icmp := make([]byte, 8+keep)
	icmp[0] = 2 // Packet Too Big
	icmp[1] = 0
	binary.BigEndian.PutUint32(icmp[4:8], uint32(mtu)) // #nosec G115 -- mtu bounded above
	copy(icmp[8:], original[:keep])

	pseudo := make([]byte, 40+len(icmp))
	copy(pseudo[0:16], src)
	copy(pseudo[16:32], dst)
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(icmp))) // #nosec G115 -- keep is capped so icmp <= 1232+8
	pseudo[39] = 58                                              // ICMPv6
	copy(pseudo[40:], icmp)
	binary.BigEndian.PutUint16(pseudo[40+2:40+4], checksum(pseudo))

	out := make([]byte, 40+len(icmp))
	out[0] = 0x60
	binary.BigEndian.PutUint16(out[4:6], uint16(len(icmp))) // #nosec G115 -- icmp <= 1280
	out[6] = 58
	out[7] = 64
	copy(out[8:24], src)
	copy(out[24:40], dst)
	copy(out[40:], pseudo[40:])
	return out
}

// checksum computes the RFC 1071 one's-complement checksum.
func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum) // #nosec G115 -- masked to 16 bits above
}
