package session

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"sort"

	"github.com/aa-blinov/vibe-vpn/internal/transport"
)

// ClientSession is a read-only snapshot of one authenticated client session,
// used by the server control socket and the web dashboard. It contains no key
// material beyond the client's public key and its short fingerprint.
type ClientSession struct {
	SID            uint32 `json:"sid"`
	IP             string `json:"ip,omitempty"`
	IP6            string `json:"ip6,omitempty"`
	ClientKey      string `json:"client_key,omitempty"`
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
	RemoteAddr     string `json:"remote_addr,omitempty"`
	ConnectedAt    int64  `json:"connected_at"`
	LastSeen       int64  `json:"last_seen"`
	TxPackets      uint64 `json:"tx_packets"`
	TxBytes        uint64 `json:"tx_bytes"`
	RxPackets      uint64 `json:"rx_packets"`
	RxBytes        uint64 `json:"rx_bytes"`
	Dropped        uint64 `json:"dropped"`
	Rekeys         uint64 `json:"rekeys"`
	Migrations     uint64 `json:"migrations"`
	BatchesTx      uint64 `json:"batches_tx"`
	BatchesRx      uint64 `json:"batches_rx"`
}

// Sessions returns a snapshot of every authenticated live session, oldest
// connection first. Pending (unauthenticated) sessions are not included.
func (m *Manager) Sessions() []ClientSession {
	m.mu.Lock()
	sessions := make([]*serverSession, 0, len(m.byID))
	for _, s := range m.byID {
		sessions = append(sessions, s)
	}
	m.mu.Unlock()
	out := make([]ClientSession, 0, len(sessions))
	for _, s := range sessions {
		cs := ClientSession{
			SID:         s.sid,
			ConnectedAt: s.created.Unix(),
			LastSeen:    s.lastRecvUnix.Load(),
			TxPackets:   s.stats.PacketsSent.Load(),
			TxBytes:     s.stats.BytesSent.Load(),
			RxPackets:   s.stats.PacketsReceived.Load(),
			RxBytes:     s.stats.BytesReceived.Load(),
			Dropped:     s.stats.PacketsDropped.Load(),
			Rekeys:      s.stats.Rekeys.Load(),
			Migrations:  s.stats.Migrations.Load(),
			BatchesTx:   s.stats.BatchesSent.Load(),
			BatchesRx:   s.stats.BatchesReceived.Load(),
		}
		if s.ip != nil {
			cs.IP = s.ip.String()
		}
		if s.ip6 != nil {
			cs.IP6 = s.ip6.String()
		}
		if cs.LastSeen == 0 {
			cs.LastSeen = cs.ConnectedAt
		}
		if len(s.clientKey) > 0 {
			cs.ClientKey = base64.RawStdEncoding.EncodeToString(s.clientKey)
			sum := sha256.Sum256(s.clientKey)
			cs.KeyFingerprint = hex.EncodeToString(sum[:6])
		}
		if r, ok := s.t.(transport.RemoteAddr); ok {
			cs.RemoteAddr = r.RemoteAddr()
		}
		out = append(out, cs)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ConnectedAt != out[j].ConnectedAt {
			return out[i].ConnectedAt < out[j].ConnectedAt
		}
		return out[i].SID < out[j].SID
	})
	return out
}
