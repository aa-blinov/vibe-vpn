package session

import (
	"encoding/binary"
	"errors"
)

// maxBatchEntries caps one MsgDataBatch payload. The byte budget (<= MTU)
// usually binds first; the count only bounds pathological tiny packets.
const maxBatchEntries = 64

var errBadBatch = errors.New("session: malformed data batch")

// encodeBatch packs IP packets as repeated [len:2][packet] entries. The
// payload is then sealed as a single AEAD frame of type MsgDataBatch,
// saving one nonce/tag/inner header per extra packet.
func encodeBatch(pkts [][]byte) ([]byte, error) {
	total := 0
	for _, p := range pkts {
		if len(p) == 0 || len(p) > 65535 {
			return nil, errBadBatch
		}
		total += 2 + len(p)
	}
	out := make([]byte, 0, total)
	for _, p := range pkts {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(p))) // #nosec G115 -- bounded by the check above
		out = append(out, l[:]...)
		out = append(out, p...)
	}
	return out, nil
}

// walkBatch validates and iterates entries in a MsgDataBatch payload. fn
// receives sub-slices valid only during the call. Trailing garbage, zero
// lengths and oversized counts are rejected.
func walkBatch(payload []byte, fn func(pkt []byte) error) error {
	if len(payload) == 0 {
		return errBadBatch
	}
	count := 0
	for len(payload) > 0 {
		if len(payload) < 2 || count >= maxBatchEntries {
			return errBadBatch
		}
		n := int(binary.BigEndian.Uint16(payload[:2]))
		payload = payload[2:]
		if n == 0 || n > len(payload) {
			return errBadBatch
		}
		if err := fn(payload[:n]); err != nil {
			return err
		}
		payload = payload[n:]
		count++
	}
	if count == 0 {
		return errBadBatch
	}
	return nil
}

func (c *Client) handleDataBatch(payload []byte, tun TUN) error {
	err := walkBatch(payload, func(pkt []byte) error {
		return c.handleData(pkt, tun)
	})
	if err != nil {
		if errors.Is(err, errBadBatch) {
			c.stats.PacketsDropped.Add(1)
		}
		return nil
	}
	c.stats.BatchesReceived.Add(1)
	return nil
}

func (s *serverSession) handleDataBatch(payload []byte) error {
	err := walkBatch(payload, func(pkt []byte) error {
		return s.handleData(pkt)
	})
	if err != nil {
		if errors.Is(err, errBadBatch) {
			s.stats.PacketsDropped.Add(1)
		}
		return nil
	}
	s.stats.BatchesReceived.Add(1)
	return nil
}
