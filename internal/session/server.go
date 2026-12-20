package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/aa-blinov/vibe-vpn/internal/crypto"
	"github.com/aa-blinov/vibe-vpn/internal/framing"
	"github.com/aa-blinov/vibe-vpn/internal/ippkt"
	"github.com/aa-blinov/vibe-vpn/internal/pcap"
	"github.com/aa-blinov/vibe-vpn/internal/protocol"
	"github.com/aa-blinov/vibe-vpn/internal/transport"
)

const (
	DefaultMaxSessions          = 1024
	DefaultMaxPendingHandshakes = 2048
	maxPendingPerIP             = 64
)

// ServerConfig configures the server side of the tunnel.
type ServerConfig struct {
	Keypair          *crypto.Keypair
	Subnet           *net.IPNet
	Subnet6          *net.IPNet // optional IPv6 subnet; nil disables IPv6 in the tunnel
	MTU              int
	Keepalive        time.Duration
	SessionTimeout   time.Duration
	HandshakeTimeout time.Duration
	Peers            map[string][]byte // allowlist by client public key; nil or empty = allow any
	MaxSessions      int
	// MaxPendingHandshakes caps sessions that have not authenticated yet.
	// These never occupy a real session slot or an address (see adopt).
	MaxPendingHandshakes int
	Shaping              framing.Shaping
	Pcap                 *pcap.Writer
	Log                  *log.Logger
}

// ServerStats holds aggregate counters across all sessions.
type ServerStats struct {
	Sessions      atomic.Int64
	SessionsTotal atomic.Uint64
	Dropped       atomic.Uint64
	Handshakes    atomic.Uint64
}

// Manager owns all server-side sessions and the mapping between client
// addresses and session objects.
type Manager struct {
	cfg    ServerConfig
	gw     net.IP
	prefix int
	gw6    net.IP
	pfx6   int

	mu          sync.Mutex
	byID        map[uint32]*serverSession
	byIP        map[[4]byte]*serverSession
	byIP6       map[[16]byte]*serverSession
	byStatic    map[string]*serverSession
	nextID      uint32
	pending     int
	pendingByIP map[string]int

	peersMu sync.RWMutex
	peers   map[string][]byte // client allowlist; empty = allow any

	pool      *ipPool
	pool6     *ipPool6
	stats     ServerStats
	dataPlane TUN

	// Aggregate traffic across all sessions.
	txPackets, txBytes atomic.Uint64
	rxPackets, rxBytes atomic.Uint64

	// Anti-DoS handshake cookies.
	cookieSecret [32]byte
	cookieRateMu sync.Mutex
	cookieRate   map[string]*rateBucket
}

// NewManager creates a session manager for the given subnet.
// Rate limiting for handshake1 to mitigate spoofed-source DoS.
const (
	handshakeRateLimit  = 20
	handshakeRateWindow = 10 * time.Second
	cookieWindowSeconds = 3600
	// Handshake message 1 is 52 bytes on the wire; a client under the
	// stateless cookie gate appends a 32-byte cookie (84 bytes).
	handshake1Len       = 52
	handshake1CookieLen = handshake1Len + protocol.CookieLen
)

type rateBucket struct {
	count uint32
	reset time.Time
}

func NewManager(cfg ServerConfig) (*Manager, error) {
	if cfg.Subnet == nil {
		return nil, errors.New("session: server requires a subnet")
	}
	ones, _ := cfg.Subnet.Mask.Size()
	if ones < 2 {
		return nil, errors.New("session: subnet too small")
	}
	gw := gateway(cfg.Subnet)
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = DefaultMaxSessions
	}
	if cfg.MaxPendingHandshakes <= 0 {
		cfg.MaxPendingHandshakes = DefaultMaxPendingHandshakes
	}
	pool := newIPPool(cfg.Subnet)
	// Clamp the session cap to what the subnet can actually address, and say
	// so loudly: the historical defaults (1024 sessions on a /24) disagreed.
	if cap := pool.capacity(); cfg.MaxSessions > cap {
		if cfg.Log != nil {
			cfg.Log.Printf("session: max_sessions %d exceeds subnet capacity %d; clamping (widen subnet or lower max_sessions)", cfg.MaxSessions, cap)
		}
		cfg.MaxSessions = cap
	}
	m := &Manager{
		cfg:          cfg,
		gw:           gw,
		prefix:       ones,
		byID:         make(map[uint32]*serverSession),
		byIP:         make(map[[4]byte]*serverSession),
		byIP6:        make(map[[16]byte]*serverSession),
		byStatic:     make(map[string]*serverSession),
		pendingByIP:  make(map[string]int),
		pool:         pool,
		peers:        cfg.Peers,
		cookieSecret: [32]byte{},
		cookieRate:   make(map[string]*rateBucket),
	}
	if cfg.Subnet6 != nil && cfg.Subnet6.IP.To4() == nil {
		ones6, bits6 := cfg.Subnet6.Mask.Size()
		if bits6 != 128 || ones6 < 64 {
			return nil, errors.New("session: subnet6 must be an IPv6 /64 or larger network")
		}
		m.pool6 = newIPPool6(cfg.Subnet6)
		m.gw6 = m.pool6.gatewayIP()
		m.pfx6 = ones6
	}
	var cs [32]byte
	rand.Read(cs[:])
	m.cookieSecret = cs
	return m, nil
}

// Gateway6 returns the tunnel-side IPv6 address of the server, or nil when
// IPv6 is disabled.
func (m *Manager) Gateway6() net.IP {
	if m.gw6 == nil {
		return nil
	}
	return append(net.IP(nil), m.gw6...)
}

// requireCookie reports whether a handshake from the given client IP must
// first present a cookie (rate limiting).
func (m *Manager) requireCookie(ipKey string) bool {
	m.cookieRateMu.Lock()
	defer m.cookieRateMu.Unlock()
	b, ok := m.cookieRate[ipKey]
	if !ok || time.Now().After(b.reset) {
		m.cookieRate[ipKey] = &rateBucket{count: 1, reset: time.Now().Add(handshakeRateWindow)}
		return false
	}
	b.count++
	return b.count > handshakeRateLimit
}

// cookieFor returns a valid cookie for the client IP.
func (m *Manager) cookieFor(ip []byte) []byte {
	win := time.Now().Unix() / cookieWindowSeconds
	c := crypto.MakeCookie(m.cookieSecret[:], ip, win)
	return c[:]
}

// cookieChallenge builds the wire challenge sent instead of handshake
// message 2 when a client is rate limited: the 32-byte cookie followed by
// random padding, for a total of 48 bytes — the same length as a real
// message 2, so the challenge is not a length fingerprint.
func (m *Manager) cookieChallenge(ip []byte) []byte {
	out := make([]byte, protocol.CookieChallengeLen)
	copy(out, m.cookieFor(ip))
	// Trailing bytes are random filler only; the client ignores them.
	filler := out[protocol.CookieLen:]
	randRead(filler)
	return out
}

// validCookie checks the cookie for the current or previous window.
func (m *Manager) validCookie(ip, cookie []byte) bool {
	win := time.Now().Unix() / cookieWindowSeconds
	if crypto.CheckCookie(m.cookieSecret[:], ip, cookie, win) {
		return true
	}
	return crypto.CheckCookie(m.cookieSecret[:], ip, cookie, win-1)
}

// AdmitFirstDatagram is the stateless admission gate for the first datagram
// from an unknown remote address (the UDP listener runs it before allocating
// an endpoint or pending session).
//
//   - A frame authenticated as MsgMigrate under an existing session key is
//     admitted; the target session re-checks it through its replay window.
//   - A handshake1 without a cookie, or with an invalid/expired cookie, gets
//     a cookie challenge via reply and is dropped.
//   - A handshake1 carrying a valid cookie is admitted to the pending pool.
//   - Anything else is dropped silently.
//
// It allocates no pending slot, session, goroutine or endpoint; only a
// challenge reply is written for handshake-shaped datagrams.
func (m *Manager) AdmitFirstDatagram(ip net.IP, data []byte, reply func([]byte) error) bool {
	if len(data) > 0 && m.findMigrationTarget(data) != nil {
		return true
	}
	if ip == nil {
		return false
	}
	switch len(data) {
	case handshake1CookieLen:
		cookie := data[len(data)-protocol.CookieLen:]
		if m.validCookie(ip, cookie) {
			return true
		}
		if reply != nil {
			_ = reply(m.cookieChallenge(ip))
		}
		return false
	case handshake1Len:
		if reply != nil {
			_ = reply(m.cookieChallenge(ip))
		}
		return false
	default:
		// Drop malformed or unknown first datagrams without state.
		return false
	}
}

func gateway(n *net.IPNet) net.IP {
	ip := n.IP.To4()
	out := make(net.IP, 4)
	copy(out, ip)
	out[3]++
	return out
}

// Gateway returns the tunnel-side address of the server.
func (m *Manager) Gateway() net.IP { return m.gw }

// Stats returns aggregate server statistics.
func (m *Manager) Stats() *ServerStats { return &m.stats }

// Traffic returns the aggregate packets/bytes counters.
func (m *Manager) Traffic() (txPkts, txBytes, rxPkts, rxBytes uint64) {
	return m.txPackets.Load(), m.txBytes.Load(), m.rxPackets.Load(), m.rxBytes.Load()
}

// Active returns the number of live sessions.
func (m *Manager) Active() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.byID)
}

// CloseAll stops every live session (used in tests and on shutdown).
func (m *Manager) CloseAll() {
	m.mu.Lock()
	sessions := make([]*serverSession, 0, len(m.byID))
	for _, s := range m.byID {
		sessions = append(sessions, s)
	}
	m.mu.Unlock()
	for _, s := range sessions {
		if s.cancel != nil {
			s.cancel()
		}
	}
}

// allowPeer reports whether a client static public key is permitted.
func (m *Manager) allowPeer(pub []byte) bool {
	m.peersMu.RLock()
	defer m.peersMu.RUnlock()
	if len(m.peers) == 0 {
		return true
	}
	_, ok := m.peers[base64.RawStdEncoding.EncodeToString(pub)]
	return ok
}

// SetPeers replaces the client allowlist at runtime (used for config reload).
// A nil or empty map allows any client.
func (m *Manager) SetPeers(peers map[string][]byte) {
	m.peersMu.Lock()
	defer m.peersMu.Unlock()
	m.peers = peers
}

// HandleTransport is called by the transport layer when a new peer appears.
// It starts a session run loop. The returned bool tells the transport whether
// to accept the peer.
func (m *Manager) HandleTransport(t transport.Transport) bool {
	// Remote address only bounds unauthenticated pending handshakes; the
	// identity check is Noise (client static key) at handshake3.
	ipKey := ""
	if r, ok := t.(transport.RemoteAddr); ok {
		if host, _, err := net.SplitHostPort(r.RemoteAddr()); err == nil {
			ipKey = host
		}
	}
	m.mu.Lock()
	if m.pending >= m.cfg.MaxPendingHandshakes ||
		(ipKey != "" && m.pendingByIP[ipKey] >= maxPendingPerIP) {
		m.mu.Unlock()
		m.stats.Dropped.Add(1)
		return false
	}
	m.pending++
	if ipKey != "" {
		m.pendingByIP[ipKey]++
	}
	s := &serverSession{
		mgr:            m,
		t:              t,
		created:        time.Now(),
		lastRecv:       time.Now(),
		pendingIP:      ipKey,
		pendingCounted: true,
		pacer:          newPacer(m.cfg.Shaping.PacingBytesPerSec),
		recvCh:         make(chan recvResult, 512),
		replyCh:        make(chan []byte, 512),
		migrateCh:      make(chan migrateReq),
		readerDone:     make(chan struct{}),
	}
	s.lastRecvUnix.Store(s.lastRecv.Unix())
	m.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	s.ctx = ctx
	s.cancel = cancel
	go s.run()
	return true
}

// Pending returns the number of unauthenticated handshake sessions.
func (m *Manager) Pending() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pending
}

func (m *Manager) allocIDLocked() uint32 {
	for {
		m.nextID++
		if m.nextID == 0 {
			m.nextID = 1
		}
		if _, ok := m.byID[m.nextID]; !ok {
			return m.nextID
		}
	}
}

// adopt assigns the client IP after a successful handshake and registers the
// session. A reconnecting client (same static key) takes over its previous IP
// and bumps the old session.
func (m *Manager) adopt(s *serverSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.releasePendingLocked(s)
	key := base64.RawStdEncoding.EncodeToString(s.clientKey)
	old := m.byStatic[key]
	if old != nil && old != s {
		// Reconnect: reuse the previous addresses. Capacity is unchanged
		// (the old authenticated session is bumped).
		s.ip, s.ip6 = old.ip, old.ip6
		s.sid = m.allocIDLocked()
		s.authenticated = true
		m.byID[s.sid] = s
		m.stats.Sessions.Add(1)
		m.stats.SessionsTotal.Add(1)
		m.byStatic[key] = s
		m.byIP[[4]byte(s.ip)] = s
		if s.ip6 != nil {
			m.byIP6[[16]byte(s.ip6.To16())] = s
		}
		old.transferred = true
		if old.cancel != nil {
			old.cancel()
		}
		delete(m.byID, old.sid)
		m.stats.Handshakes.Add(1)
		return nil
	}
	if len(m.byID) >= m.cfg.MaxSessions {
		return errors.New("session: max sessions reached")
	}
	ip, err := m.pool.alloc(s.requestedIP)
	if err != nil {
		return err
	}
	s.ip = ip
	if m.pool6 != nil {
		ip6, err := m.pool6.alloc()
		if err != nil {
			m.pool.release(ip)
			return err
		}
		s.ip6 = ip6
	}
	s.sid = m.allocIDLocked()
	s.authenticated = true
	m.byID[s.sid] = s
	m.stats.Sessions.Add(1)
	m.stats.SessionsTotal.Add(1)
	m.byStatic[key] = s
	m.byIP[[4]byte(s.ip)] = s
	if s.ip6 != nil {
		m.byIP6[[16]byte(s.ip6.To16())] = s
	}
	m.stats.Handshakes.Add(1)
	return nil
}

// remove releases a session's resources.
// releasePendingLocked moves a session out of the unauthenticated pending
// pool exactly once (at adopt or teardown). Caller holds m.mu.
func (m *Manager) releasePendingLocked(s *serverSession) {
	if !s.pendingCounted {
		return
	}
	s.pendingCounted = false
	m.pending--
	if s.pendingIP != "" {
		m.pendingByIP[s.pendingIP]--
		if m.pendingByIP[s.pendingIP] <= 0 {
			delete(m.pendingByIP, s.pendingIP)
		}
	}
}

func (m *Manager) remove(s *serverSession) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.releasePendingLocked(s)
	if !s.authenticated {
		return
	}
	if s.sid != 0 && m.byID[s.sid] == s {
		delete(m.byID, s.sid)
	}
	if s.ip != nil {
		k := [4]byte(s.ip)
		if m.byIP[k] == s {
			delete(m.byIP, k)
		}
		if !s.transferred {
			m.pool.release(s.ip)
		}
	}
	if s.ip6 != nil {
		k6 := [16]byte(s.ip6.To16())
		if m.byIP6[k6] == s {
			delete(m.byIP6, k6)
		}
		if !s.transferred && m.pool6 != nil {
			m.pool6.release(s.ip6)
		}
	}
	if s.clientKey != nil {
		key := base64.RawStdEncoding.EncodeToString(s.clientKey)
		if m.byStatic[key] == s {
			delete(m.byStatic, key)
		}
	}
	m.stats.Sessions.Add(-1)
}

// LookupIP returns the session owning an IPv4 address, or nil.
func (m *Manager) LookupIP(ip net.IP) *SessionView {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byIP[[4]byte(ip)]
	if !ok {
		return nil
	}
	return &SessionView{sid: s.sid, ip: s.ip}
}

// LookupIP6 returns the session owning an IPv6 address, or nil.
func (m *Manager) LookupIP6(ip net.IP) *SessionView {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byIP6[[16]byte(ip.To16())]
	if !ok || s.ip6 == nil {
		return nil
	}
	return &SessionView{sid: s.sid, ip: s.ip6}
}

// SessionView is a read-only snapshot of a session for the data plane.
type SessionView struct {
	sid uint32
	ip  net.IP
}

// Reply sends an IP packet from the server to a client session.
func (m *Manager) Reply(v *SessionView, pkt []byte) bool {
	m.mu.Lock()
	s, ok := m.byID[v.sid]
	m.mu.Unlock()
	if !ok {
		m.stats.Dropped.Add(1)
		return false
	}
	select {
	case s.replyCh <- pkt:
		return true
	default:
		m.stats.Dropped.Add(1)
		return false
	}
}

// TunLoop reads packets from the server's TUN and routes them to the right
// client session by destination address. It returns when ctx is cancelled.
func (m *Manager) TunLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		pkt, err := m.tun().ReadPacket()
		if err != nil {
			return
		}
		h, ok := ippkt.ParseAny(pkt)
		if !ok {
			m.stats.Dropped.Add(1)
			continue
		}
		if m.cfg.Pcap != nil {
			m.cfg.Pcap.WritePacket(pkt)
		}
		var v *SessionView
		if h.Version == 6 {
			v = m.LookupIP6(h.Dst)
		} else {
			v = m.LookupIP(h.Dst)
		}
		if v == nil {
			m.stats.Dropped.Add(1)
			continue
		}
		m.Reply(v, pkt)
	}
}

// tun returns the data-plane interface (set via SetTUN).
func (m *Manager) tun() TUN { return m.dataPlane }

// SetTUN installs the server's data plane.
func (m *Manager) SetTUN(t TUN) { m.dataPlane = t }

// SetDebugPcap installs a capture sink for the server TUN traffic.
func (m *Manager) SetDebugPcap(w *pcap.Writer) { m.cfg.Pcap = w }

// serverSession is one tunneled client.
type serverSession struct {
	mgr     *Manager
	sid     uint32
	t       transport.Transport
	created time.Time

	hs          *crypto.Handshake
	clientKey   []byte
	requestedIP net.IP
	ip          net.IP
	ip6         net.IP
	tag         [4]byte

	rekeyHs       *crypto.Handshake
	rekeying      bool
	rekeyStart    time.Time
	rekeyMsg2     []byte
	keys          *Keys
	prevKeys      *Keys
	prevKeysUntil time.Time
	peerCaps      atomic.Uint32

	stats        Stats
	lastRecv     time.Time
	lastRecvUnix atomic.Int64
	lastDataSend time.Time
	recvCh       chan recvResult
	replyCh      chan []byte

	ctx    context.Context
	cancel context.CancelFunc

	transferred    bool
	authenticated  bool
	pendingIP      string
	pendingCounted bool
	pacer          *pacer
	migrateCh      chan migrateReq
	readerDone     chan struct{}

	probeMu      sync.RWMutex
	probeActive  [32]byte
	probePrev    [32]byte
	probeHasPrev bool
	detached     bool // transport handed to another session (migration)
}

// migrateReq asks an authenticated session to adopt a placeholder's new
// transport after the migration frame has been authenticated.
type migrateReq struct {
	t    transport.Transport
	data []byte
	resp chan error
}

var errMigrated = errors.New("session: migrated")

// setProbe publishes the receive key snapshots used to identify migration
// frames on a new transport. It never touches replay state.
func (s *serverSession) setProbe(active, prev *Keys) {
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	if active != nil {
		s.probeActive = active.recvKey
	} else {
		s.probeActive = [32]byte{}
	}
	if prev != nil {
		s.probePrev = prev.recvKey
		s.probeHasPrev = true
	} else {
		s.probePrev = [32]byte{}
		s.probeHasPrev = false
	}
}

// findMigrationTarget scans authenticated sessions for one whose receive key
// authenticates data as a MsgMigrate frame. Decryption uses an independent
// AEAD instance and does not touch replay windows; the target session later
// opens the frame normally (enforcing replay) before accepting the switch.
func (m *Manager) findMigrationTarget(data []byte) *serverSession {
	m.mu.Lock()
	sessions := make([]*serverSession, 0, len(m.byID))
	for _, s := range m.byID {
		sessions = append(sessions, s)
	}
	m.mu.Unlock()
	for _, s := range sessions {
		s.probeMu.RLock()
		active, prev, hasPrev := s.probeActive, s.probePrev, s.probeHasPrev
		s.probeMu.RUnlock()
		tag := s.tag
		if probeMigration(active, tag, data) || (hasPrev && probeMigration(prev, tag, data)) {
			return s
		}
	}
	return nil
}

func probeMigration(key [32]byte, tag [4]byte, data []byte) bool {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return false
	}
	f, err := framing.Open(aead, data)
	if err != nil {
		return false
	}
	return f.Tag == tag && f.Type == protocol.MsgMigrate
}

// tryMigrate handles the first frame of a placeholder session: if it belongs
// to an existing authenticated session, hand the new transport over and set up
// a forwarding reader for subsequent frames.
func (m *Manager) tryMigrate(from *serverSession, data []byte) (bool, error) {
	target := m.findMigrationTarget(data)
	if target == nil {
		return false, nil
	}
	req := migrateReq{
		t:    from.t,
		data: append([]byte(nil), data...),
		resp: make(chan error, 1),
	}
	select {
	case target.migrateCh <- req:
	case <-target.ctx.Done():
		return true, errors.New("session: migration target closed")
	case <-from.ctx.Done():
		return true, errFatal
	}
	select {
	case err := <-req.resp:
		if err != nil {
			return true, err
		}
		from.detached = true
		// The pending slot is free as soon as the path is handed over;
		// the placeholder's run loop now forwards frames for the target until
		// either side closes.
		m.remove(from)
		forwardRecv(from.recvCh, target.recvCh, target.ctx.Done(), from.readerDone)
		return true, nil
	case <-target.ctx.Done():
		return true, errors.New("session: migration target closed")
	case <-from.ctx.Done():
		return true, errFatal
	}
}

// forwardRecv pipes frames from a placeholder's transport reader into the
// migrated session's stable receive channel until either session ends or the
// new transport's reader exits.
func forwardRecv(src <-chan recvResult, dst chan<- recvResult, done, readerDone <-chan struct{}) {
	for {
		select {
		case r := <-src:
			if !deliverRecv(r, dst, done) {
				return
			}
		case <-done:
			return
		case <-readerDone:
			// The carrier's read loop ended; deliver frames that were
			// already queued before it stopped, then return.
			for {
				select {
				case r := <-src:
					if !deliverRecv(r, dst, done) {
						return
					}
				default:
					return
				}
			}
		}
	}
}

func deliverRecv(r recvResult, dst chan<- recvResult, done <-chan struct{}) bool {
	select {
	case dst <- r:
		return true
	case <-done:
		return false
	}
}

// handleMigrate authenticates the migration frame, confirms on the new
// transport and atomically swaps the session's transport. Keys, replay
// windows, addresses and pending rekey state are preserved.
func (s *serverSession) handleMigrate(req migrateReq) error {
	if s.keys == nil || req.t == nil {
		return errors.New("session: migration unavailable")
	}
	f, _, err := s.openFrame(req.data)
	if err != nil {
		return err
	}
	if f.Tag != s.tag || f.Type != protocol.MsgMigrate {
		return errors.New("session: not a migration frame")
	}
	// Confirm on the new transport before closing the old one, so a failed
	// ack leaves the existing transport usable.
	if !s.encryptSendVia(req.t, protocol.MsgMigrateAck, nil) {
		return errors.New("session: migration ack send failed")
	}
	old := s.t
	s.t = req.t
	if old != nil {
		_ = old.Close()
	}
	s.touch()
	s.stats.Migrations.Add(1)
	return nil
}

// touch records authenticated receive activity for timeout handling and the
// session list.
func (s *serverSession) touch() {
	now := time.Now()
	s.lastRecv = now
	s.lastRecvUnix.Store(now.Unix())
}

func (s *serverSession) run() {
	defer s.finish()
	go s.transportReader(s.t, s.recvCh, s.readerDone)

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	var decoyCh <-chan time.Time
	var decoyTimer *time.Timer
	if s.mgr.cfg.Shaping.DecoyInterval > 0 {
		decoyTimer = time.NewTimer(s.mgr.cfg.Shaping.DecoyInterval)
		decoyCh = decoyTimer.C
		defer decoyTimer.Stop()
	}

	for {
		select {
		case <-s.ctx.Done():
			return
		case req := <-s.migrateCh:
			req.resp <- s.handleMigrate(req)
		case r := <-s.recvCh:
		drainLoop:
			for r := r; ; {
				if !s.drainRecv(r) {
					return
				}
				select {
				case r2 := <-s.recvCh:
					r = r2
				default:
					break drainLoop
				}
			}
		case pkt := <-s.replyCh:
			s.sendReplies(pkt)
		case <-ticker.C:
			if s.keys == nil && time.Since(s.created) > s.mgr.cfg.HandshakeTimeout {
				return // handshake never completed
			}
			if time.Since(s.lastRecv) > s.mgr.cfg.SessionTimeout {
				s.sendClose()
				return
			}
			if s.rekeying && time.Since(s.rekeyStart) > s.mgr.cfg.HandshakeTimeout {
				s.rekeying = false
				s.rekeyHs = nil // keep old keys
				s.rekeyMsg2 = nil
			}
			if s.prevKeys != nil && !s.prevKeysUntil.IsZero() && time.Now().After(s.prevKeysUntil) {
				s.prevKeys = nil
				s.prevKeysUntil = time.Time{}
				s.setProbe(s.keys, nil)
			}
		case <-decoyCh:
			if s.keys != nil && time.Since(s.lastDataSend) >= s.mgr.cfg.Shaping.DecoyInterval {
				s.sendDecoy()
			}
			if decoyTimer != nil {
				decoyTimer.Reset(decoyJitter(s.mgr.cfg.Shaping.DecoyInterval))
			}
		}
	}
}

// drainRecv handles one received frame and reports whether the session should
// keep running (false means a fatal error or closed transport).
func (s *serverSession) drainRecv(r recvResult) bool {
	if r.err != nil {
		return false
	}
	s.touch()
	if err := s.handle(r.data); err != nil {
		if errors.Is(err, errFatal) || errors.Is(err, errMigrated) {
			releaseBuf(s.t, r.data)
			return false
		}
	}
	releaseBuf(s.t, r.data)
	return true
}

func (s *serverSession) transportReader(t transport.Transport, ch chan recvResult, done chan struct{}) {
	defer close(done)
	for {
		b, err := t.Receive()
		if err != nil {
			return
		}
		select {
		case ch <- recvResult{data: b}:
		case <-s.ctx.Done():
			return
		}
	}
}

func (s *serverSession) finish() {
	s.mgr.remove(s)
	if !s.detached && s.t != nil {
		_ = s.t.Close()
	}
	s.sendCloseQuiet()
	if s.cancel != nil {
		s.cancel()
	}
	if s.mgr.cfg.Log != nil {
		s.mgr.cfg.Log.Printf("session %d closed (%s)", s.sid, s.stats.Dump("server"))
	}
}

func (s *serverSession) sendCloseQuiet() {
	if s.keys != nil {
		s.encryptSend(protocol.MsgClose, nil)
	}
}

var errFatal = errors.New("session: fatal")

// handle dispatches one datagram. Before the handshake completes every
// datagram is treated as a raw Noise message; afterwards every datagram must
// open as an AEAD session frame.
// openFrame decrypts with the active epoch or, during the post-rekey
// grace period, with the previous one (frames reordered across the switch).
func (s *serverSession) openFrame(data []byte) (framing.Frame, bool, error) {
	f, err := s.keys.open(data)
	if err == nil {
		return f, false, nil
	}
	if s.prevKeys != nil && !s.prevKeysUntil.IsZero() && time.Now().Before(s.prevKeysUntil) {
		if f2, err2 := s.prevKeys.open(data); err2 == nil {
			return f2, true, nil
		}
	}
	return framing.Frame{}, false, err
}

func (s *serverSession) handle(data []byte) error {
	if s.keys == nil {
		if s.hs == nil {
			if handled, err := s.mgr.tryMigrate(s, data); handled {
				if err != nil {
					return errFatal
				}
				return errMigrated
			}
			return s.handshake1(data)
		}
		return s.handshake3(data)
	}
	f, fromPrev, err := s.openFrame(data)
	if err != nil {
		s.stats.PacketsDropped.Add(1)
		return nil
	}
	if f.Tag != s.tag {
		s.stats.PacketsDropped.Add(1)
		return nil
	}
	if fromPrev {
		s.stats.PrevKeyOpens.Add(1)
	}
	switch f.Type {
	case protocol.MsgData:
		return s.handleData(f.Payload)
	case protocol.MsgDataBatch:
		return s.handleDataBatch(f.Payload)
	case protocol.MsgKeepalive:
		return s.handleKeepalive(f.Payload)
	case protocol.MsgClose:
		return errFatal
	case protocol.MsgDecoy:
		return nil
	case protocol.MsgCapabilities:
		if len(f.Payload) >= 1 {
			s.peerCaps.Store(uint32(f.Payload[0] & protocol.SupportedCapabilities))
		}
		return nil
	case protocol.MsgRekeyAck, protocol.MsgMigrateAck, protocol.MsgMigrate:
		return nil
	case protocol.MsgRekey1:
		return s.rekey1(f.Payload)
	case protocol.MsgRekey3:
		return s.rekey3(f.Payload)
	default:
		return nil // assign/others are server-invalid; ignore
	}
}

func (s *serverSession) handshake1(data []byte) error {
	if s.hs != nil || s.keys != nil {
		return nil
	}
	// Anti-DoS: XK message 1 is always 52 bytes (32-byte ephemeral + AEAD tag
	// over the 4-byte session tag payload). A client under the cookie gate
	// appends a 32-byte cookie, making the frame 84 bytes. The cookie is
	// verified BEFORE the expensive Noise DH.
	cookie := []byte(nil)
	switch len(data) {
	case handshake1CookieLen:
		cookie = data[len(data)-protocol.CookieLen:]
		data = data[:len(data)-protocol.CookieLen]
	case handshake1Len:
	default:
		// Black-hole behaviour: a malformed first frame is silently dropped
		// and the session waits for the handshake timeout, instead of
		// closing instantly — an instant close is itself a fingerprint on
		// the raw (stream) transport, where a silent service looks alike.
		return nil
	}
	ip := s.peerIP()
	if ip != nil {
		if cookie == nil {
			if s.mgr.requireCookie(ip.String()) {
				return s.sendRaw(s.mgr.cookieChallenge(ip))
			}
		} else if !s.mgr.validCookie(ip, cookie) {
			return s.sendRaw(s.mgr.cookieChallenge(ip))
		}
	}

	hs, err := crypto.NewServerHandshake(s.mgr.cfg.Keypair)
	if err != nil {
		return errFatal
	}
	payload, _, _, err := hs.Read(data)
	if err != nil {
		return errFatal // malformed handshake message
	}
	if len(payload) != 4 {
		return errFatal // first message must carry the session tag
	}
	copy(s.tag[:], payload)
	m2, _, _, err := hs.Write(nil)
	if err != nil {
		return nil
	}
	s.hs = hs
	return s.sendRaw(m2)
}

// peerIP returns the client's IP address, or nil if it cannot be determined.
func (s *serverSession) peerIP() net.IP {
	r, ok := s.t.(transport.RemoteAddr)
	if !ok {
		return nil
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr())
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}

func (s *serverSession) handshake3(data []byte) error {
	if s.hs == nil {
		return nil
	}
	payload, c2s, s2c, err := s.hs.Read(data)
	if err != nil {
		return errFatal // authentication failure
	}
	// Newer clients put their preferred IPv4 address (4 bytes) in the
	// encrypted handshake3 payload; older clients send no payload. The pool
	// treats it as a hint and falls back to the next free address when it is
	// invalid, outside the subnet or already taken.
	if len(payload) == 4 {
		s.requestedIP = net.IPv4(payload[0], payload[1], payload[2], payload[3])
	}
	s.clientKey = s.hs.PeerStatic()
	if !s.mgr.allowPeer(s.clientKey) {
		return errFatal // unknown peer
	}
	if err := s.mgr.adopt(s); err != nil {
		return errFatal // no free addresses
	}
	s.keys = newKeys(false, c2s, s2c)
	s.setProbe(s.keys, nil)
	s.hs = nil
	s.encryptSend(protocol.MsgAssign, assignPayload(Assignment{
		IP: s.ip, Gateway: s.mgr.gw, Prefix: s.mgr.prefix,
		IP6: s.ip6, Gateway6: s.mgr.gw6, Prefix6: s.mgr.pfx6,
	}))
	// Advertise extensions after the assignment; old clients ignore the
	// unknown frame type and simply never batch.
	s.encryptSend(protocol.MsgCapabilities, []byte{protocol.SupportedCapabilities})
	return nil
}

func (s *serverSession) rekey1(noiseMsg []byte) error {
	if s.keys == nil {
		return nil
	}
	if s.rekeying && s.rekeyHs != nil {
		// Retransmitted rekey1: resend the cached rekey2 so a lost reply
		// does not stall the handshake.
		if len(s.rekeyMsg2) > 0 {
			s.encryptSend(protocol.MsgRekey2, s.rekeyMsg2)
		}
		return nil
	}
	hs, err := crypto.NewServerHandshake(s.mgr.cfg.Keypair)
	if err != nil {
		return nil
	}
	if _, _, _, err := hs.Read(noiseMsg); err != nil {
		return nil
	}
	m2, _, _, err := hs.Write(nil)
	if err != nil {
		return nil
	}
	s.rekeyHs = hs
	s.rekeying = true
	s.rekeyStart = time.Now()
	s.rekeyMsg2 = append([]byte(nil), m2...)
	s.encryptSend(protocol.MsgRekey2, m2)
	return nil
}

func (s *serverSession) rekey3(noiseMsg []byte) error {
	if !s.rekeying || s.rekeyHs == nil {
		// Duplicate rekey3 from a client that missed our ack: confirm again
		// under the current (new) keys so the client can switch.
		if s.keys != nil {
			s.sendRekeyAck()
		}
		return nil
	}
	_, c2s, s2c, err := s.rekeyHs.Read(noiseMsg)
	if err != nil {
		// Abort the rekey; old keys stay in effect.
		s.rekeying = false
		s.rekeyHs = nil
		s.rekeyMsg2 = nil
		return nil
	}
	if !bytes.Equal(s.rekeyHs.PeerStatic(), s.clientKey) {
		s.rekeying = false
		s.rekeyHs = nil
		s.rekeyMsg2 = nil
		return nil
	}
	old := s.keys
	s.keys = newKeys(false, c2s, s2c)
	s.prevKeys = old
	s.prevKeysUntil = time.Now().Add(rekeyGracePeriod)
	s.setProbe(s.keys, s.prevKeys)
	s.rekeying = false
	s.rekeyHs = nil
	s.rekeyMsg2 = nil
	s.stats.Rekeys.Add(1)
	if !s.rekeyStart.IsZero() {
		s.stats.RekeyNanos.Store(int64(time.Since(s.rekeyStart)))
	}
	s.sendRekeyAck()
	return nil
}

func (s *serverSession) sendRekeyAck() {
	if s.keys != nil {
		s.encryptSend(protocol.MsgRekeyAck, nil)
	}
}

func (s *serverSession) handleData(pt []byte) error {
	if s.keys == nil {
		return nil
	}
	if s.ip == nil {
		s.stats.PacketsDropped.Add(1)
		return nil
	}
	h, ok := ippkt.ParseAny(pt)
	if !ok {
		s.stats.PacketsDropped.Add(1)
		return nil
	}
	if h.Version == 6 {
		if s.ip6 == nil || !h.Src.Equal(s.ip6) {
			s.stats.PacketsDropped.Add(1)
			return nil // spoofed source (or IPv6 disabled)
		}
	} else if !h.Src.Equal(s.ip) {
		s.stats.PacketsDropped.Add(1)
		return nil // spoofed source
	}
	if len(pt) > s.mgr.cfg.MTU {
		s.stats.PacketsDropped.Add(1)
		s.sendPTB(pt, h.Version)
		return nil
	}
	if s.mgr.cfg.Pcap != nil {
		s.mgr.cfg.Pcap.WritePacket(pt)
	}
	if err := s.mgr.tun().WritePacket(pt); err != nil {
		return nil
	}
	s.stats.PacketsReceived.Add(1)
	s.stats.BytesReceived.Add(uint64(len(pt)))
	s.stats.recordSize(len(pt))
	s.mgr.rxPackets.Add(1)
	s.mgr.rxBytes.Add(uint64(len(pt)))
	return nil
}

// sendPTB answers a too-large packet from the client with an ICMP
// Fragmentation Needed / Packet Too Big carrying the tunnel MTU, delayed
// through the reply queue like any other packet to the client.
func (s *serverSession) sendPTB(original []byte, version int) {
	var router net.IP
	if version == 6 {
		router = s.mgr.gw6
	} else {
		router = s.mgr.gw
	}
	reply := ippkt.PTB(original, s.mgr.cfg.MTU, router)
	if reply == nil {
		return
	}
	s.stats.PTBSent.Add(1)
	select {
	case s.replyCh <- reply:
	default:
	}
}

// sendReplies drains queued server-to-client packets and batches several
// of them into one MsgDataBatch when the client advertised CapBatching.
func (s *serverSession) sendReplies(first []byte) {
	var batch [][]byte
	total := 0
	flush := func() {
		if len(batch) == 0 {
			return
		}
		s.flushDataBatch(batch)
		batch = batch[:0]
		total = 0
	}
	add := func(pkt []byte) {
		if len(pkt) == 0 || s.keys == nil || s.ip == nil {
			return
		}
		if len(pkt) > s.mgr.cfg.MTU {
			s.stats.PacketsDropped.Add(1)
			return
		}
		if len(batch) > 0 && total+2+len(pkt) > s.mgr.cfg.MTU {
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
		case p2 := <-s.replyCh:
			add(p2)
		default:
			flush()
			return
		}
	}
	flush()
}

func (s *serverSession) flushDataBatch(pkts [][]byte) {
	if len(pkts) == 0 {
		return
	}
	if len(pkts) == 1 {
		s.encryptSend(protocol.MsgData, pkts[0])
		return
	}
	if s.peerCaps.Load()&uint32(protocol.CapBatching) != 0 {
		if payload, err := encodeBatch(pkts); err == nil && s.encryptSend(protocol.MsgDataBatch, payload) {
			s.stats.BatchesSent.Add(1)
			return
		}
	}
	for _, p := range pkts {
		s.encryptSend(protocol.MsgData, p)
	}
}

func (s *serverSession) handleKeepalive(pt []byte) error {
	if s.keys == nil {
		return nil
	}
	s.encryptSend(protocol.MsgKeepalive, pt)
	return nil
}

func (s *serverSession) sendDecoy() {
	payload := make([]byte, 16+cryptoRandInt(64))
	randRead(payload)
	s.encryptSend(protocol.MsgDecoy, payload)
}

func (s *serverSession) encryptSend(typ byte, pt []byte) bool {
	return s.encryptSendVia(s.t, typ, pt)
}

// encryptSendVia seals one frame with the active keys and sends it on dst.
// It is used both for normal sends (dst == s.t) and for the migration ack on
// the incoming replacement transport before s.t is swapped.
func (s *serverSession) encryptSendVia(dst transport.Transport, typ byte, pt []byte) bool {
	if s.keys == nil || dst == nil {
		return false
	}
	padding := s.mgr.cfg.Shaping.PaddingFor(framing.InnerHeaderLen + len(pt))
	if typ == protocol.MsgData || typ == protocol.MsgDataBatch {
		s.pacer.wait(s.mgr.cfg.Shaping.WireLen(framing.InnerHeaderLen + len(pt)))
	}
	wire, _ := s.keys.seal(s.tag, typ, pt, makePadding(padding))
	err := dst.Send(wire)
	framing.PutWire(wire)
	if err != nil {
		return false
	}
	s.stats.PacketsSent.Add(1)
	s.stats.BytesSent.Add(uint64(len(wire)))
	s.stats.recordSize(len(pt))
	s.mgr.txPackets.Add(1)
	s.mgr.txBytes.Add(uint64(len(wire)))
	if typ == protocol.MsgData {
		s.lastDataSend = time.Now()
	}
	return true
}

// sendRaw transmits a raw (unframed) message, used for the initial handshake.
func (s *serverSession) sendRaw(b []byte) error {
	if len(b) == 0 || len(b) > protocol.MaxPayload {
		return errors.New("session: payload too large")
	}
	return s.t.Send(b)
}

func (s *serverSession) sendClose() {
	s.encryptSend(protocol.MsgClose, nil)
}

// randRead fills b from the crypto RNG.
func randRead(b []byte) {
	_, _ = rand.Read(b)
}

// ipPool allocates client addresses inside the subnet, avoiding the gateway.
type ipPool struct {
	mu      sync.Mutex
	network *net.IPNet
	gateway [4]byte
	used    map[[4]byte]bool
}

func newIPPool(n *net.IPNet) *ipPool {
	var g [4]byte
	ip := gateway(n)
	copy(g[:], ip)
	return &ipPool{network: n, gateway: g, used: make(map[[4]byte]bool)}
}

func (p *ipPool) inRange(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	if [4]byte(ip4) == p.gateway {
		return false
	}
	return p.network.Contains(ip4)
}

func (p *ipPool) alloc(preferred net.IP) (net.IP, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if preferred != nil && p.inRange(preferred) {
		k := [4]byte(preferred.To4())
		if !p.used[k] {
			p.used[k] = true
			return preferred.To4(), nil
		}
	}
	// First free address above the gateway.
	base := p.network.IP.To4()
	hosts := (1 << (32 - p.prefixBits())) - 2 // minus network and broadcast
	for i := 1; i <= hosts; i++ {
		cand := make(net.IP, 4)
		copy(cand, base)
		ipu := uint32(cand[0])<<24 | uint32(cand[1])<<16 | uint32(cand[2])<<8 | uint32(cand[3])
		ipu += uint32(i)
		// #nosec G115 -- each byte is a masked octet of a uint32 IPv4 address.
		cand = net.IPv4(byte(ipu>>24), byte(ipu>>16), byte(ipu>>8), byte(ipu)).To4()
		k := [4]byte(cand)
		if k == p.gateway {
			continue
		}
		if !p.used[k] {
			p.used[k] = true
			return cand, nil
		}
	}
	return nil, errors.New("session: subnet exhausted")
}

func (p *ipPool) release(ip net.IP) {
	ip4 := ip.To4()
	if ip4 == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.used, [4]byte(ip4))
}

func (p *ipPool) prefixBits() int {
	ones, _ := p.network.Mask.Size()
	return ones
}

// capacity returns the number of client addresses the subnet can hand out
// (all hosts minus network, broadcast and the gateway itself).
func (p *ipPool) capacity() int {
	ones := p.prefixBits()
	if ones >= 31 {
		return 0
	}
	n := (1 << (32 - ones)) - 3
	if n < 0 {
		return 0
	}
	return n
}

// ipPool6 allocates /128 client addresses sequentially inside an IPv6
// subnet (typically a ULA /64). The gateway is network+1; clients start at
// network+2. Sequential allocation keeps the state tiny and deterministic.
type ipPool6 struct {
	mu      sync.Mutex
	network *net.IPNet
	base    [16]byte
	next    uint64
	used    map[[16]byte]bool
}

func newIPPool6(n *net.IPNet) *ipPool6 {
	var base [16]byte
	copy(base[:], n.IP.To16())
	return &ipPool6{network: n, base: base, used: make(map[[16]byte]bool)}
}

func (p *ipPool6) gatewayIP() net.IP {
	return p.addrAt(1)
}

func (p *ipPool6) addrAt(i uint64) net.IP {
	var b [16]byte
	copy(b[:], p.base[:])
	// Add i into the low 64 bits (subnets are /64 or larger here).
	v := binary.BigEndian.Uint64(b[8:16]) + i
	binary.BigEndian.PutUint64(b[8:16], v)
	return append(net.IP(nil), b[:]...)
}

func (p *ipPool6) alloc() (net.IP, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for {
		p.next++
		if p.next < 2 {
			p.next = 2
		}
		ip := p.addrAt(p.next)
		if !p.network.Contains(ip) {
			return nil, errors.New("session: IPv6 subnet exhausted")
		}
		k := [16]byte(ip.To16())
		if !p.used[k] {
			p.used[k] = true
			return ip, nil
		}
	}
}

func (p *ipPool6) release(ip net.IP) {
	if ip == nil {
		return
	}
	k := [16]byte(ip.To16())
	p.mu.Lock()
	delete(p.used, k)
	p.mu.Unlock()
}
