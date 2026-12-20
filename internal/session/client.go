package session

import (
	"context"
	"encoding/binary"
	"errors"
	"log"
	"net"
	"sync/atomic"
	"time"

	"github.com/aa-blinov/vibe-vpn/internal/crypto"
	"github.com/aa-blinov/vibe-vpn/internal/framing"
	"github.com/aa-blinov/vibe-vpn/internal/ippkt"
	"github.com/aa-blinov/vibe-vpn/internal/pcap"
	"github.com/aa-blinov/vibe-vpn/internal/protocol"
	"github.com/aa-blinov/vibe-vpn/internal/transport"
)

const (
	reconnectBackoff = 2 * time.Second
	// maxWireSeq is the largest wire sequence number before the uint32 field
	// wraps; a rekey is forced below it.
	maxWireSeq = uint64(1)<<32 - 1024
	// rekeyGracePeriod is how long the previous key epoch is still accepted
	// after a rekey completes, covering frames reordered across the switch.
	rekeyGracePeriod = 15 * time.Second
	// rekeyRetryInterval is how often an unanswered rekey step is retransmitted.
	rekeyRetryInterval = 500 * time.Millisecond
	// rekeyConfirmTimeout forces a reconnect if the server never confirms
	// the new epoch, before the previous-epoch grace on either side runs out.
	rekeyConfirmTimeout = 10 * time.Second
)

// nextRekeyTime adds ±20% jitter to the configured rekey interval so key
// rotation is not a predictable periodic event.
func nextRekeyTime(now time.Time, base time.Duration) time.Time {
	if base <= 0 {
		return time.Time{}
	}
	pct := 80 + cryptoRandInt(41) // 80..120
	return now.Add(time.Duration(int64(base) * int64(pct) / 100))
}

var errRekeyFailed = errors.New("session: rekey failed")

// ClientConfig configures the client side of a session.
type ClientConfig struct {
	Dial              func() (transport.Transport, error)
	Keypair           *crypto.Keypair
	ServerPublic      []byte
	MTU               int
	Keepalive         time.Duration
	SessionTimeout    time.Duration
	HandshakeTimeout  time.Duration
	RekeyAfterPackets uint64
	RekeyAfterTime    time.Duration
	ClientIP          net.IP // optional preferred address inside the server subnet
	Shaping           framing.Shaping
	Pcap              *pcap.Writer
	Log               *log.Logger
	// OnConnected, when set, is called after a session handshake
	// completes. The CLI uses it to reset its transport failover order
	// so a successful session prefers the primary carrier again.
	OnConnected func()
}

// Client is a VPN client session. All protocol state is mutated from a single
// run-loop goroutine, so no internal locking is needed.
type Client struct {
	cfg ClientConfig
	t   transport.Transport

	keys          *Keys
	prevKeys      *Keys // previous receive epoch, accepted until prevKeysUntil
	prevKeysUntil time.Time
	pendingKeys   *Keys // new epoch after rekey3, awaiting server confirmation
	rekeyMsg1     []byte
	rekeyMsg3     []byte

	tag    [4]byte
	ip     net.IP
	gw     net.IP
	prefix int
	ip6    net.IP
	gw6    net.IP
	pfx6   int

	requestedIP net.IP
	connected   bool
	lastRekey   time.Time
	nextRekeyAt time.Time
	rekeying    bool
	rekeyHs     *crypto.Handshake
	rekeyStart  time.Time
	peerCaps    atomic.Uint32

	stats        Stats
	lastRecv     time.Time
	lastDataSend time.Time

	recvCh   chan recvResult
	done     chan struct{}
	localTUN TUN    // data plane bound to the running session (for ICMP replies)
	pacer    *pacer // optional token-bucket pacing of data frames
}

type recvResult struct {
	data []byte
	err  error
}

// NewClient builds a client session.
func NewClient(cfg ClientConfig) *Client {
	return &Client{
		cfg:         cfg,
		requestedIP: cfg.ClientIP,
		done:        make(chan struct{}),
		pacer:       newPacer(cfg.Shaping.PacingBytesPerSec),
	}
}

// IP returns the address assigned by the server (valid after a successful
// handshake). The returned slice is a copy.
func (c *Client) IP() net.IP {
	if c.ip == nil {
		return nil
	}
	return append(net.IP(nil), c.ip...)
}

// Gateway returns the tunnel-side address of the server.
func (c *Client) Gateway() net.IP {
	if c.gw == nil {
		return nil
	}
	return append(net.IP(nil), c.gw...)
}

// Prefix returns the subnet prefix assigned by the server.
func (c *Client) Prefix() int { return c.prefix }

// IP6 returns the assigned IPv6 address, or nil when the server has no
// IPv6 subnet. The returned slice is a copy.
func (c *Client) IP6() net.IP {
	if c.ip6 == nil {
		return nil
	}
	return append(net.IP(nil), c.ip6...)
}

// Gateway6 returns the tunnel-side IPv6 gateway, or nil if IPv6 is disabled.
func (c *Client) Gateway6() net.IP {
	if c.gw6 == nil {
		return nil
	}
	return append(net.IP(nil), c.gw6...)
}

// Prefix6 returns the assigned IPv6 prefix length (0 when disabled).
func (c *Client) Prefix6() int { return c.pfx6 }

// Assignment returns the full current address assignment.
func (c *Client) Assignment() Assignment {
	return Assignment{IP: c.IP(), Gateway: c.Gateway(), Prefix: c.prefix, IP6: c.IP6(), Gateway6: c.Gateway6(), Prefix6: c.pfx6}
}

// Stats returns the session statistics.
func (c *Client) Stats() *Stats { return &c.stats }

// Run drives the session until ctx is cancelled. onAssign is invoked (from the
// run loop) after every successful handshake with the assigned addresses; the
// caller should (re)configure the TUN address and routes accordingly.
func (c *Client) Run(ctx context.Context, tun TUN, onAssign func(Assignment)) error {
	defer close(c.done)
	c.localTUN = tun
	defer func() { c.localTUN = nil }()

	tunCh := make(chan []byte, 256)
	go func() {
		for {
			pkt, err := tun.ReadPacket()
			if err != nil {
				if c.cfg.Log != nil {
					c.cfg.Log.Printf("tun read loop exited: %v", err)
				}
				return
			}
			select {
			case tunCh <- pkt:
			case <-c.done:
				return
			}
		}
	}()

	// Initial connection (retrying until ctx is cancelled). The backoff timer
	// is armed from the start so the retry loop never blocks on a stale timer.
	backoff := time.NewTimer(reconnectBackoff)
	defer backoff.Stop()
	for {
		if err := c.connect(ctx); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-backoff.C:
		}
		backoff.Reset(reconnectBackoff)
	}
	c.lastRecv = time.Now()
	if onAssign != nil {
		onAssign(c.Assignment())
	}

	keepalive := time.NewTicker(c.cfg.Keepalive)
	defer keepalive.Stop()
	rekeyRetry := time.NewTicker(rekeyRetryInterval)
	defer rekeyRetry.Stop()

	var decoyCh <-chan time.Time
	var decoyTimer *time.Timer
	if c.cfg.Shaping.DecoyInterval > 0 {
		decoyTimer = time.NewTimer(c.cfg.Shaping.DecoyInterval)
		decoyCh = decoyTimer.C
		defer decoyTimer.Stop()
	}

	for {
		select {
		case <-ctx.Done():
			c.sendClose()
			c.teardownTransport()
			return nil

		case pkt := <-tunCh:
			if pkt == nil {
				continue
			}
			c.sendPackets(pkt, tunCh)

		case r := <-c.recvCh:
			// Drain any further buffered frames in the same iteration to cut
			// down on goroutine wakeups under sustained load.
		drainLoop:
			for r := r; ; {
				if c.drainRecv(r, tun, ctx, onAssign) {
					break drainLoop
				}
				select {
				case r2 := <-c.recvCh:
					r = r2
				default:
					break drainLoop
				}
			}

		case <-keepalive.C:
			if time.Since(c.lastRecv) > c.deadAfter() {
				if !c.tryMigrate(ctx) {
					c.reconnect(ctx, tun, onAssign)
				}
				continue
			}
			if c.connected {
				c.sendKeepalive()
				c.maybeRekey()
			}
			c.expirePrevKeys(time.Now())

		case now := <-rekeyRetry.C:
			if c.maintainRekey(now) {
				c.reconnect(ctx, tun, onAssign)
			}

		case <-decoyCh:
			if c.connected && time.Since(c.lastDataSend) >= c.cfg.Shaping.DecoyInterval {
				c.sendDecoy()
			}
			if decoyTimer != nil {
				decoyTimer.Reset(decoyJitter(c.cfg.Shaping.DecoyInterval))
			}
		}
	}
}

// deadAfter is how long the client waits without any authenticated frame
// before treating the peer/path as dead. It is three keepalive intervals
// (minimum 500 ms for fast tests), never longer than session_timeout. This is
// deliberately much shorter than the idle session lifetime so a server
// restart or blackholed path triggers migration/reconnect in seconds instead
// of leaving the tunnel route silently blackholed for minutes.
func (c *Client) deadAfter() time.Duration {
	d := 3 * c.cfg.Keepalive
	if d < 500*time.Millisecond {
		d = 500 * time.Millisecond
	}
	if c.cfg.SessionTimeout > 0 && d > c.cfg.SessionTimeout {
		d = c.cfg.SessionTimeout
	}
	return d
}

// drainRecv handles one received frame and reports whether the run loop should
// stop draining (a reconnect replaced the receive channel).
func (c *Client) drainRecv(r recvResult, tun TUN, ctx context.Context, onAssign func(Assignment)) bool {
	if r.err != nil {
		if !c.tryMigrate(ctx) {
			c.reconnect(ctx, tun, onAssign)
		}
		return true
	}
	c.lastRecv = time.Now()
	if err := c.handleFrame(r.data, tun); err != nil {
		if errors.Is(err, ErrPeerClosed) {
			c.reconnect(ctx, tun, onAssign)
			return true
		}
		// Malformed frames are counted and ignored.
	}
	releaseBuf(c.t, r.data)
	return false
}

// connect establishes a fresh connection: transport, handshake, keys and IP
// assignment. It re-creates the receive channel so stale frames from a
// previous connection are discarded.
func (c *Client) connect(ctx context.Context) error {
	c.teardownTransport()
	t, err := c.cfg.Dial()
	if err != nil {
		return err
	}
	c.t = t
	c.recvCh = make(chan recvResult, 512)
	go c.transportReader(t, c.recvCh)
	return c.handshake(ctx)
}

func (c *Client) transportReader(t transport.Transport, ch chan recvResult) {
	for {
		b, err := t.Receive()
		if err != nil {
			select {
			case ch <- recvResult{err: err}:
			default:
			}
			return
		}
		select {
		case ch <- recvResult{data: b}:
		case <-c.done:
			return
		}
	}
}

// handshake performs the Noise XK handshake and waits for the address
// assignment. Handshake messages are raw Noise messages; the assignment is the
// first encrypted session frame.
func (c *Client) handshake(ctx context.Context) error {
	start := time.Now()

	tag := randomTag()
	hs, err := crypto.NewClientHandshake(c.cfg.Keypair, c.cfg.ServerPublic)
	if err != nil {
		return err
	}

	m1, _, _, err := hs.Write(tag[:])
	if err != nil {
		return err
	}
	var cookie []byte
	if err := c.sendRaw(m1); err != nil {
		return err
	}
	if c.cfg.Log != nil {
		c.cfg.Log.Printf("sent handshake1 (%d bytes)", len(m1))
	}

	// Wait for message 2; if the server demands a cookie, retry message 1 with
	// the cookie appended (server-side rate limiting).
	if err := c.waitHandshakeReply(ctx, hs, &cookie, &m1, tag[:]); err != nil {
		if c.cfg.Log != nil {
			c.cfg.Log.Printf("handshake1 reply: %v", err)
		}
		return err
	}

	// Optional preferred IPv4 address in the encrypted handshake3 payload. The
	// server honors it when the address is free and inside its subnet; an older
	// server ignores the extra payload, so this stays backward compatible. An
	// empty payload keeps the legacy "first free pool address" behavior.
	var wantIP []byte
	if c.requestedIP != nil {
		if ip4 := c.requestedIP.To4(); ip4 != nil {
			wantIP = ip4
		}
	}
	m3, c2s, s2c, err := hs.Write(wantIP)
	if err != nil {
		return err
	}
	if c2s == nil || s2c == nil {
		return errors.New("session: handshake did not complete")
	}
	if err := c.sendRaw(m3); err != nil {
		return err
	}

	c.tag = tag
	c.keys = newKeys(true, c2s, s2c)

	rawAssign, err := c.waitAssign(ctx)
	if err != nil {
		c.keys = nil
		return err
	}
	assign, err := parseAssign(rawAssign)
	if err != nil {
		c.keys = nil
		return err
	}

	c.ip, c.gw, c.prefix = assign.IP, assign.Gateway, assign.Prefix
	c.ip6, c.gw6, c.pfx6 = assign.IP6, assign.Gateway6, assign.Prefix6
	c.requestedIP = assign.IP
	c.connected = true
	c.lastRekey = time.Now()
	c.nextRekeyAt = nextRekeyTime(c.lastRekey, c.cfg.RekeyAfterTime)
	c.stats.Handshakes.Add(1)
	c.stats.HandshakeNanos.Store(int64(time.Since(start)))
	if c.cfg.OnConnected != nil {
		c.cfg.OnConnected()
	}
	// Advertise protocol extensions; peers that do not know the frame
	// type ignore it, and batching stays off until both sides confirm
	// (the server replies with its own capabilities).
	c.encryptSend(protocol.MsgCapabilities, []byte{protocol.SupportedCapabilities})
	return nil
}

// waitHandshakeReply waits for noise message 2. If a cookie challenge
// arrives, it re-sends message 1 with the cookie appended and continues.
func (c *Client) waitHandshakeReply(ctx context.Context, hs *crypto.Handshake, cookie *[]byte, m1 *[]byte, tag []byte) error {
	t := time.NewTimer(c.cfg.HandshakeTimeout)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			return ErrTimeout
		case r := <-c.recvCh:
			if r.err != nil {
				releaseBuf(c.t, r.data)
				return r.err
			}
			_, _, _, err := hs.Read(r.data)
			if err == nil {
				releaseBuf(c.t, r.data)
				return nil
			}
			// A cookie challenge is padded to 48 bytes — the same length as a
			// real message 2, which hs.Read above already failed to parse.
			// The cookie is the first CookieLen bytes; the rest is filler.
			if len(r.data) == protocol.CookieChallengeLen && *cookie == nil {
				*cookie = append([]byte(nil), r.data[:protocol.CookieLen]...)
				releaseBuf(c.t, r.data)
				*m1 = append(*m1, *cookie...)
				if err := c.sendRaw(*m1); err != nil {
					return err
				}
				continue
			}
			// Legacy 32-byte challenge from older servers.
			if len(r.data) == protocol.CookieLen && *cookie == nil {
				*cookie = append([]byte(nil), r.data...)
				releaseBuf(c.t, r.data)
				*m1 = append(*m1, *cookie...)
				if err := c.sendRaw(*m1); err != nil {
					return err
				}
				continue
			}
			releaseBuf(c.t, r.data)
		}
	}
}

// waitAssign consumes session frames until the address assignment arrives.
func (c *Client) waitAssign(ctx context.Context) ([]byte, error) {
	t := time.NewTimer(c.cfg.HandshakeTimeout)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
			return nil, ErrTimeout
		case r := <-c.recvCh:
			if r.err != nil {
				return nil, r.err
			}
			f, err := c.keys.open(r.data)
			releaseBuf(c.t, r.data)
			if err != nil {
				continue
			}
			if f.Tag != c.tag {
				continue
			}
			if f.Type == protocol.MsgAssign {
				// payload aliases the released buffer; copy it before returning
				return append([]byte(nil), f.Payload...), nil
			}
		}
	}
}

// openFrame decrypts data with the active key epoch, falling back to the
// previous epoch during the post-rekey grace period and to the pending epoch
// while a rekey confirmation is awaited.
func (c *Client) openFrame(data []byte) (framing.Frame, bool, bool, error) {
	f, err := c.keys.open(data)
	if err == nil {
		return f, false, false, nil
	}
	if c.prevKeys != nil && time.Now().Before(c.prevKeysUntil) {
		if f2, err2 := c.prevKeys.open(data); err2 == nil {
			return f2, true, false, nil
		}
	}
	if c.pendingKeys != nil {
		if f3, err3 := c.pendingKeys.open(data); err3 == nil {
			return f3, false, true, nil
		}
	}
	return framing.Frame{}, false, false, err
}

func (c *Client) handleFrame(data []byte, tun TUN) error {
	if c.keys == nil {
		c.stats.PacketsDropped.Add(1)
		return nil
	}
	f, fromPrev, fromPending, err := c.openFrame(data)
	if err != nil {
		c.stats.PacketsDropped.Add(1)
		return nil
	}
	if f.Tag != c.tag {
		c.stats.PacketsDropped.Add(1)
		return nil
	}
	if fromPrev {
		c.stats.PrevKeyOpens.Add(1)
	}
	if fromPending {
		c.promotePendingKeys()
	}
	switch f.Type {
	case protocol.MsgData:
		return c.handleData(f.Payload, tun)

	case protocol.MsgDataBatch:
		return c.handleDataBatch(f.Payload, tun)

	case protocol.MsgKeepalive:
		if len(f.Payload) == 8 {
			// #nosec G115 -- a forged cookie only skews RTT and the result is clamped below.
			sent := time.Unix(0, int64(binary.BigEndian.Uint64(f.Payload)))
			if rtt := time.Since(sent); rtt > 0 && rtt < time.Minute {
				c.stats.RecordRTT(rtt)
			}
		}
		return nil

	case protocol.MsgClose:
		return ErrPeerClosed

	case protocol.MsgDecoy:
		return nil

	case protocol.MsgRekeyAck:
		return nil

	case protocol.MsgMigrate, protocol.MsgMigrateAck:
		return nil

	case protocol.MsgCapabilities:
		if len(f.Payload) >= 1 {
			c.peerCaps.Store(uint32(f.Payload[0] & protocol.SupportedCapabilities))
		}
		return nil

	case protocol.MsgRekey2:
		if c.rekeying && c.rekeyHs != nil {
			if err := c.continueRekey(f.Payload); err != nil {
				c.rekeying = false
				c.rekeyHs = nil
				c.rekeyMsg1 = nil
			}
		}
		return nil
	}
	return nil
}

func (c *Client) handleData(pt []byte, tun TUN) error {
	if len(pt) > c.cfg.MTU || !c.allowsPacket(pt) {
		c.stats.PacketsDropped.Add(1)
		return nil
	}
	if c.cfg.Pcap != nil {
		c.cfg.Pcap.WritePacket(pt)
	}
	if err := tun.WritePacket(pt); err != nil {
		return nil
	}
	c.stats.PacketsReceived.Add(1)
	c.stats.BytesReceived.Add(uint64(len(pt)))
	c.stats.recordSize(len(pt))
	return nil
}

// sendPackets drains queued TUN packets into batches sized to the tunnel
// MTU and sends them: a single packet keeps MsgData, several packets use
// MsgDataBatch when the peer negotiated CapBatching, otherwise each packet
// is sent individually. Oversized packets get an ICMP Packet Too Big /
// Fragmentation Needed reply instead of disappearing silently.
func (c *Client) sendPackets(first []byte, tunCh <-chan []byte) {
	var batch [][]byte
	total := 0

	flush := func() {
		if len(batch) == 0 {
			return
		}
		c.flushDataBatch(batch)
		batch = batch[:0]
		total = 0
	}
	add := func(pkt []byte) {
		if len(pkt) == 0 {
			return
		}
		if len(pkt) > c.cfg.MTU {
			c.stats.PacketsDropped.Add(1)
			router := c.gw
			if len(pkt) > 0 && pkt[0]>>4 == 6 {
				router = c.gw6
			}
			if reply := ippkt.PTB(pkt, c.cfg.MTU, router); reply != nil {
				_ = c.tunWrite(reply)
				c.stats.PTBSent.Add(1)
			}
			return
		}
		if !c.allowsPacket(pkt) {
			c.stats.PacketsDropped.Add(1)
			return
		}
		if len(batch) > 0 && total+2+len(pkt) > c.cfg.MTU {
			flush()
		}
		batch = append(batch, pkt)
		total += 2 + len(pkt)
		if len(batch) >= maxBatchEntries {
			flush()
		}
	}

	add(first)
	for len(batch) < maxBatchEntries {
		select {
		case p2 := <-tunCh:
			if p2 == nil {
				flush()
				return
			}
			add(p2)
		default:
			flush()
			return
		}
	}
	flush()
}

// tunWrite is used for ICMP replies generated on the client's local stack;
// the current run's TUN is stored in the context of sendPackets by the
// caller via Client.currentTUN (see Run).
func (c *Client) tunWrite(pkt []byte) error {
	if c.localTUN == nil {
		return errors.New("session: no TUN")
	}
	return c.localTUN.WritePacket(pkt)
}

func (c *Client) flushDataBatch(pkts [][]byte) {
	if len(pkts) == 0 {
		return
	}
	if c.cfg.Pcap != nil {
		for _, p := range pkts {
			c.cfg.Pcap.WritePacket(p)
		}
	}
	if len(pkts) == 1 {
		if !c.encryptSend(protocol.MsgData, pkts[0]) {
			c.stats.PacketsDropped.Add(1)
		}
		return
	}
	if c.peerCaps.Load()&uint32(protocol.CapBatching) != 0 {
		if payload, err := encodeBatch(pkts); err == nil && c.encryptSend(protocol.MsgDataBatch, payload) {
			c.stats.BatchesSent.Add(1)
			return
		}
	}
	for _, p := range pkts {
		if !c.encryptSend(protocol.MsgData, p) {
			c.stats.PacketsDropped.Add(1)
		}
	}
}

func (c *Client) sendKeepalive() {
	var cookie [8]byte
	binary.BigEndian.PutUint64(cookie[:], uint64(time.Now().UnixNano()))
	c.encryptSend(protocol.MsgKeepalive, cookie[:])
}

func (c *Client) sendDecoy() {
	payload := make([]byte, 16+cryptoRandInt(64))
	randRead(payload)
	c.encryptSend(protocol.MsgDecoy, payload)
}

func (c *Client) maybeRekey() {
	if c.keys == nil || c.rekeying || c.pendingKeys != nil {
		return
	}
	// Hard safety threshold: never let the uint32 wire sequence number wrap.
	if c.keys.Seq() >= maxWireSeq {
		c.startRekey()
		return
	}
	if c.cfg.RekeyAfterPackets > 0 && c.keys.Seq() >= c.cfg.RekeyAfterPackets {
		c.startRekey()
		return
	}
	if c.cfg.RekeyAfterTime > 0 && !c.nextRekeyAt.IsZero() && time.Now().After(c.nextRekeyAt) {
		c.startRekey()
	}
}

// startRekey begins a fresh Noise XK handshake inside the live session. Data
// keeps flowing under the current keys for the whole rekey; the new epoch
// only becomes active when the server confirms it with rekey-ack.
func (c *Client) startRekey() {
	if c.keys == nil || c.rekeying || c.pendingKeys != nil {
		return
	}
	hs, err := crypto.NewClientHandshake(c.cfg.Keypair, c.cfg.ServerPublic)
	if err != nil {
		return
	}
	m1, _, _, err := hs.Write(nil)
	if err != nil {
		return
	}
	if !c.encryptSend(protocol.MsgRekey1, m1) {
		return
	}
	c.rekeyHs = hs
	c.rekeying = true
	c.rekeyStart = time.Now()
	c.rekeyMsg1 = append([]byte(nil), m1...)
}

// continueRekey consumes rekey2, sends rekey3 and holds the derived keys as
// pending until a frame encrypted with them arrives from the server.
func (c *Client) continueRekey(noiseMsg []byte) error {
	if _, _, _, err := c.rekeyHs.Read(noiseMsg); err != nil {
		return errRekeyFailed
	}
	m3, c2s, s2c, err := c.rekeyHs.Write(nil)
	if err != nil || c2s == nil || s2c == nil {
		return errRekeyFailed
	}
	if !c.encryptSend(protocol.MsgRekey3, m3) {
		return errRekeyFailed
	}
	c.pendingKeys = newKeys(true, c2s, s2c)
	c.rekeyMsg3 = append([]byte(nil), m3...)
	c.rekeying = false
	c.rekeyHs = nil
	c.rekeyMsg1 = nil
	return nil
}

// promotePendingKeys makes the pending epoch active after the server has
// proven possession of the new keys, keeping the old epoch for a grace period
// so frames that were reordered across the switch still open.
func (c *Client) promotePendingKeys() {
	if c.pendingKeys == nil {
		return
	}
	old := c.keys
	c.keys = c.pendingKeys
	c.pendingKeys = nil
	c.prevKeys = old
	c.prevKeysUntil = time.Now().Add(rekeyGracePeriod)
	c.rekeyMsg3 = nil
	c.rekeying = false
	c.rekeyHs = nil
	now := time.Now()
	c.lastRekey = now
	c.nextRekeyAt = nextRekeyTime(now, c.cfg.RekeyAfterTime)
	c.stats.Rekeys.Add(1)
	if !c.rekeyStart.IsZero() {
		c.stats.RekeyNanos.Store(int64(now.Sub(c.rekeyStart)))
	}
}

// maintainRekey retransmits an unanswered rekey step and expires stale state.
// It reports whether the session should reconnect because confirmation of
// the new epoch never arrived.
func (c *Client) maintainRekey(now time.Time) bool {
	if c.rekeying && c.rekeyHs != nil && len(c.rekeyMsg1) > 0 {
		if c.cfg.HandshakeTimeout > 0 && now.Sub(c.rekeyStart) > c.cfg.HandshakeTimeout {
			// Abort this rekey attempt; the old keys remain in effect and a
			// later keepalive retries.
			c.rekeying = false
			c.rekeyHs = nil
			c.rekeyMsg1 = nil
		} else {
			c.encryptSend(protocol.MsgRekey1, c.rekeyMsg1)
		}
	}
	if c.pendingKeys != nil {
		if !c.rekeyStart.IsZero() && now.Sub(c.rekeyStart) > rekeyConfirmTimeout {
			return true // reconnect rather than let key epochs diverge
		}
		if len(c.rekeyMsg3) > 0 {
			// Retransmit message 3 until the server confirms with a new-epoch
			// frame. Duplicates are idempotent on the server (it re-sends ack).
			c.encryptSend(protocol.MsgRekey3, c.rekeyMsg3)
		}
	}
	c.expirePrevKeys(now)
	return false
}

func (c *Client) expirePrevKeys(now time.Time) {
	if c.prevKeys != nil && !c.prevKeysUntil.IsZero() && now.After(c.prevKeysUntil) {
		c.prevKeys = nil
		c.prevKeysUntil = time.Time{}
	}
}

func (c *Client) reconnect(ctx context.Context, tun TUN, onAssign func(Assignment)) {
	c.stats.Reconnects.Add(1)
	c.teardownTransport()
	backoff := time.NewTimer(reconnectBackoff)
	defer backoff.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-backoff.C:
		}
		if err := c.connect(ctx); err != nil {
			c.stats.Reconnects.Add(1)
			backoff.Reset(reconnectBackoff)
			continue
		}
		c.lastRecv = time.Now()
		if onAssign != nil {
			onAssign(c.Assignment())
		}
		return
	}
}

// teardownTransport closes the current transport and resets per-connection
// state. The receive channel is replaced by the next connect().
func (c *Client) teardownTransport() {
	c.connected = false
	c.rekeying = false
	c.rekeyHs = nil
	c.rekeyMsg1 = nil
	c.rekeyMsg3 = nil
	c.pendingKeys = nil
	c.prevKeys = nil
	c.prevKeysUntil = time.Time{}
	c.nextRekeyAt = time.Time{}
	c.peerCaps.Store(0)
	if c.t != nil {
		_ = c.t.Close()
		c.t = nil
	}
	c.keys = nil
}

func (c *Client) encryptSend(typ byte, pt []byte) bool {
	return c.sendFrameOn(c.t, typ, pt)
}

// sendFrameOn seals one frame with the active send keys and sends it on dst.
// It is shared by normal sends and by the migration request on a new carrier.
func (c *Client) sendFrameOn(dst transport.Transport, typ byte, pt []byte) bool {
	if c.keys == nil || dst == nil {
		return false
	}
	padding := c.cfg.Shaping.PaddingFor(framing.InnerHeaderLen + len(pt))
	if typ == protocol.MsgData || typ == protocol.MsgDataBatch {
		c.pacer.wait(c.cfg.Shaping.WireLen(framing.InnerHeaderLen + len(pt)))
	}
	wire, _ := c.keys.seal(c.tag, typ, pt, makePadding(padding))
	err := dst.Send(wire)
	framing.PutWire(wire)
	if err != nil {
		return false
	}
	c.stats.PacketsSent.Add(1)
	c.stats.BytesSent.Add(uint64(len(wire)))
	c.stats.recordSize(len(pt))
	if typ == protocol.MsgData || typ == protocol.MsgDataBatch {
		c.lastDataSend = time.Now()
	}
	return true
}

// tryMigrate moves the live session to a freshly dialed transport without a
// new Noise handshake: MsgMigrate (sealed under the current keys) is the
// first frame on the new carrier; the server authenticates it, preserves the
// same key epochs/replay state/address and answers MsgMigrateAck on the new
// carrier. On any failure the caller falls back to a full reconnect.
func (c *Client) tryMigrate(ctx context.Context) bool {
	if !c.connected || c.keys == nil || c.cfg.Dial == nil {
		return false
	}
	if c.peerCaps.Load()&uint32(protocol.CapMigration) == 0 {
		return false
	}
	nt, err := c.cfg.Dial()
	if err != nil || nt == nil {
		return false
	}
	if !c.sendFrameOn(nt, protocol.MsgMigrate, nil) {
		_ = nt.Close()
		return false
	}
	ackCh := make(chan recvResult, 1)
	go func() {
		b, err := nt.Receive()
		ackCh <- recvResult{data: b, err: err}
	}()
	timeout := c.cfg.HandshakeTimeout
	if timeout <= 0 || timeout > 3*time.Second {
		timeout = 3 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		_ = nt.Close()
		return false
	case <-timer.C:
		_ = nt.Close()
		return false
	case r := <-ackCh:
		if r.err != nil {
			_ = nt.Close()
			return false
		}
		f, fromPrev, fromPending, err := c.openFrame(r.data)
		releaseBuf(nt, r.data)
		if err != nil || f.Tag != c.tag || f.Type != protocol.MsgMigrateAck {
			_ = nt.Close()
			return false
		}
		if fromPrev {
			c.stats.PrevKeyOpens.Add(1)
		}
		if fromPending {
			c.promotePendingKeys()
		}
		old := c.t
		c.t = nt
		if old != nil {
			_ = old.Close()
		}
		c.recvCh = make(chan recvResult, 512)
		go c.transportReader(nt, c.recvCh)
		c.connected = true
		c.lastRecv = time.Now()
		c.stats.Migrations.Add(1)
		if c.cfg.Log != nil {
			c.cfg.Log.Printf("session migrated to a new transport (keys preserved)")
		}
		return true
	}
}

// sendRaw transmits a raw (unframed) message, used for the initial handshake.
func (c *Client) sendRaw(b []byte) error {
	if len(b) == 0 || len(b) > protocol.MaxPayload {
		return errors.New("session: payload too large")
	}
	return c.t.Send(b)
}

func (c *Client) sendClose() {
	if c.keys != nil {
		c.encryptSend(protocol.MsgClose, nil)
	}
}

// ForceTransportError simulates a transport failure (used by tests to trigger
// the reconnect path).
func (c *Client) ForceTransportError() {
	if c.t != nil {
		_ = c.t.Close()
	}
}

// allowsPacket reports whether pkt may enter the tunnel: IPv4 always, IPv6
// only when the server assigned an IPv6 address.
func (c *Client) allowsPacket(pkt []byte) bool {
	if len(pkt) < 1 {
		return false
	}
	switch pkt[0] >> 4 {
	case 4:
		return len(pkt) >= 20
	case 6:
		return c.ip6 != nil && len(pkt) >= 40
	}
	return false
}

func cryptoRandInt(n int) int {
	var b [8]byte
	randRead(b[:])
	// #nosec G115 -- a random value is reduced modulo n; signedness does not
	// affect uniformity.
	v := int64(binary.BigEndian.Uint64(b[:]))
	if v < 0 {
		v = -v
	}
	return int(v % int64(n))
}
