// Package session implements the VPN session layer: the Noise XK handshake,
// AEAD transport keys, sequence numbers, replay protection, keepalives,
// timeouts, rekeying and reconnect. It is fully transport-agnostic and only
// talks to the network through the transport.Transport interface.
//
// Session messages use the obfuscated framing defined in internal/framing:
// a random nonce followed by an AEAD ciphertext whose metadata is encrypted.
// Handshake messages are raw Noise messages with no framing at all.
package session

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"net"
	"time"

	noise "github.com/flynn/noise"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/aa-blinov/vibe-vpn/internal/framing"
	"github.com/aa-blinov/vibe-vpn/internal/protocol"
	"github.com/aa-blinov/vibe-vpn/internal/transport"
)

// TUN is the data plane the session moves IP packets across. It is satisfied
// by internal/tun.Tun and by fake implementations in tests.
type TUN interface {
	ReadPacket() ([]byte, error)
	WritePacket([]byte) error
}

// Sentinel errors surfaced by the session state machine.
var (
	ErrTimeout    = errors.New("session: timeout")
	ErrPeerClosed = errors.New("session: peer closed")
	ErrReplay     = errors.New("session: replay detected")
	ErrAuth       = errors.New("session: authentication failure")
)

const replayWindowSize = 2048

// Keys holds the active AEAD state for the send and receive directions. Each
// frame carries its own random nonce; the sender's sequence counter is
// encrypted inside the frame and only used for replay protection on the
// receiver's sliding window.
type Keys struct {
	sendAEAD cipher.AEAD
	recvAEAD cipher.AEAD
	sendSeq  uint64
	replay   *protocol.ReplayWindow
	// recvBuf is reused as the AEAD plaintext sink so decryption does not
	// allocate per frame. It is only valid until the next open; callers must
	// consume the payload synchronously.
	recvBuf []byte
	// recvKey is an immutable copy of the receive key used by the server's
	// migration scanner to authenticate a first frame from a new transport
	// without touching this epoch's replay window.
	recvKey [32]byte
}

// newKeys builds a Keys pair. c2s encrypts client->server traffic, s2c
// encrypts server->client traffic. isClient selects which of the two is "send".
func newKeys(isClient bool, c2s, s2c *noise.CipherState) *Keys {
	k := &Keys{replay: protocol.NewReplayWindow(replayWindowSize)}
	if isClient {
		k.sendAEAD, _ = aeadFrom(c2s)
		k.recvAEAD, k.recvKey = aeadFrom(s2c)
	} else {
		k.sendAEAD, _ = aeadFrom(s2c)
		k.recvAEAD, k.recvKey = aeadFrom(c2s)
	}
	return k
}

func aeadFrom(cs *noise.CipherState) (cipher.AEAD, [32]byte) {
	key := cs.UnsafeKey()
	var keyCopy [32]byte
	copy(keyCopy[:], key[:])
	a, err := chacha20poly1305.New(key[:])
	if err != nil {
		panic(err) // unreachable: key is always 32 bytes
	}
	return a, keyCopy
}

// seal encrypts a message and returns the wire bytes and the sequence number
// that was consumed.
func (k *Keys) seal(tag [4]byte, typ byte, payload, padding []byte) ([]byte, uint32) {
	// #nosec G115 -- the caller forces a rekey long before the uint32 wire
	// sequence number can wrap (see maybeRekey's hard threshold).
	seq := uint32(k.sendSeq)
	k.sendSeq++
	return framing.Seal(k.sendAEAD, tag, typ, seq, payload, padding), seq
}

// open authenticates a frame, enforces the replay window and returns the
// decrypted metadata and payload. The payload aliases the reused receive
// buffer and is only valid until the next open call; callers consume it
// synchronously.
func (k *Keys) open(wire []byte) (framing.Frame, error) {
	inner, err := framing.OpenInto(k.recvAEAD, wire, k.recvBuf)
	if err != nil {
		if errors.Is(err, framing.ErrAuth) {
			return framing.Frame{}, ErrAuth
		}
		return framing.Frame{}, err
	}
	k.recvBuf = inner[:0] // reuse the backing array next time
	f, err := framing.ParseInner(inner)
	if err != nil {
		return framing.Frame{}, err
	}
	if !k.replay.Check(uint64(f.Seq)) {
		return f, ErrReplay
	}
	k.replay.Add(uint64(f.Seq))
	return f, nil
}

// Seq returns the current send counter (used to trigger rekeying).
func (k *Keys) Seq() uint64 { return k.sendSeq }

// randomTag returns a fresh opaque session tag.
func randomTag() [4]byte {
	var t [4]byte
	randRead(t[:])
	return t
}

// releaseBuf returns a received frame's buffer to the transport, if it pools
// buffers. Must be called exactly once after the frame is consumed.
func releaseBuf(t transport.Transport, b []byte) {
	if r, ok := t.(transport.BufferReleaser); ok && b != nil {
		r.Release(b)
	}
}

// decoyJitter returns a random cover-traffic interval around base, so decoy
// frames do not fire like a metronome.
func decoyJitter(base time.Duration) time.Duration {
	if base <= 0 {
		return base
	}
	half := base / 2
	return half + time.Duration(crandInt63n(int64(base)))
}

// makePadding returns n random bytes (n <= 0 yields nil).
// crandInt63n returns a cryptographically random value in [0, n).
func crandInt63n(n int64) int64 {
	var b [8]byte
	randRead(b[:])
	// #nosec G115 -- a random value reduced modulo n; sign is irrelevant.
	return int64(binary.BigEndian.Uint64(b[:])) % n
}

func makePadding(n int) []byte {
	if n <= 0 {
		return nil
	}
	b := make([]byte, n)
	randRead(b)
	return b
}

// Assignment is the tunnel addressing handed to the client in the first
// encrypted frame. IPv6 fields are zero when the server has no IPv6 subnet.
type Assignment struct {
	IP       net.IP
	Gateway  net.IP
	Prefix   int
	IP6      net.IP
	Gateway6 net.IP
	Prefix6  int
}

// assignPayload builds the v2 assignment shared by both peers:
//
//	[prefix4:1][ip4:4][gw4:4][prefix6:1][ip6:16][gw6:16]
//
// v1 (9-byte, IPv4-only) payloads from older servers are still accepted by
// parseAssign for interoperability within a mixed deployment.
func assignPayload(a Assignment) []byte {
	b := make([]byte, 42)
	b[0] = byte(a.Prefix) // #nosec G115 -- prefix is the subnet mask bit count (<= 32)
	copy(b[1:5], a.IP.To4())
	copy(b[5:9], a.Gateway.To4())
	b[9] = byte(a.Prefix6) // #nosec G115 -- IPv6 prefix bit count (<= 128)
	if a.IP6 != nil {
		copy(b[10:26], a.IP6.To16())
	}
	if a.Gateway6 != nil {
		copy(b[26:42], a.Gateway6.To16())
	}
	return b
}

func parseAssign(b []byte) (Assignment, error) {
	switch len(b) {
	case 9: // v1, IPv4 only
		a := Assignment{
			Prefix:  int(b[0]),
			IP:      net.IP(append([]byte(nil), b[1:5]...)),
			Gateway: net.IP(append([]byte(nil), b[5:9]...)),
		}
		return a, nil
	case 42: // v2, dual-stack
		a := Assignment{
			Prefix:  int(b[0]),
			IP:      net.IP(append([]byte(nil), b[1:5]...)),
			Gateway: net.IP(append([]byte(nil), b[5:9]...)),
			Prefix6: int(b[9]),
		}
		if ip6 := b[10:26]; !isZeroIP(ip6) {
			a.IP6 = append(net.IP(nil), ip6...)
		}
		if gw6 := b[26:42]; !isZeroIP(gw6) {
			a.Gateway6 = append(net.IP(nil), gw6...)
		}
		if a.IP6 == nil {
			a.Prefix6 = 0
		}
		return a, nil
	}
	return Assignment{}, errors.New("session: malformed assignment")
}

func isZeroIP(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
