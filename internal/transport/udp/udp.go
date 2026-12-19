// Package udp provides a UDP transport for the tunnel.
package udp

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/aa-blinov/vibe-vpn/internal/transport"
)

// MaxDatagram is the largest UDP payload we accept (65507 = 65535 - 8 UDP hdr).
const MaxDatagram = 65507

// socketBufferSize is the SO_RCVBUF/SO_SNDBUF size requested for tunnel
// sockets. The kernel defaults (212 KiB on Linux, far smaller initial
// buffers on Windows) hold only ~150 tunnel datagrams, so a bulk burst
// that momentarily outruns the session goroutines is silently dropped
// by the kernel and the inner TCP flow pays a retransmit stall for it.
// Best effort: kernels cap the request (rmem_max/wmem_max), and a
// failure to size the buffer must not prevent dialing/listening.
const socketBufferSize = 4 << 20

func sizeBuffers(conn *net.UDPConn) {
	_ = conn.SetReadBuffer(socketBufferSize)
	_ = conn.SetWriteBuffer(socketBufferSize)
}

// fixedPool is a GC-stable freelist for datagram buffers (see framing).
type fixedPool struct {
	mu   sync.Mutex
	free [][]byte
	cap  int
}

func (p *fixedPool) get() []byte {
	p.mu.Lock()
	if n := len(p.free); n > 0 {
		b := p.free[n-1]
		p.free = p.free[:n-1]
		p.mu.Unlock()
		return b
	}
	p.mu.Unlock()
	return make([]byte, p.cap)
}

func (p *fixedPool) put(b []byte) {
	if cap(b) != p.cap {
		return
	}
	b = b[:p.cap]
	p.mu.Lock()
	p.free = append(p.free, b)
	p.mu.Unlock()
}

// peerKey is a fixed-size map key for a UDP endpoint (IPv4/IPv6 + port).
type peerKey struct {
	ip   [16]byte
	port uint16
	is4  bool
}

func makePeerKey(remote netip.AddrPort) peerKey {
	var k peerKey
	ip := remote.Addr().As16()
	copy(k.ip[:], ip[:])
	k.port = remote.Port()
	k.is4 = remote.Addr().Is4()
	return k
}

var errClosed = errors.New("udp: transport closed")

// bufPool provides reusable datagram buffers (a GC-stable freelist).
var bufPool = fixedPool{cap: MaxDatagram}

// Client is a connected UDP transport: one socket, one remote peer. It reads
// datagrams in the background and hands them out one at a time via Receive.
type Client struct {
	conn   *net.UDPConn
	remote *net.UDPAddr

	recvCh    chan []byte
	done      chan struct{}
	closeOnce sync.Once
}

// Dial connects to a remote UDP address, e.g. "1.2.3.4:4433".
func Dial(addr string) (*Client, error) {
	remote, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, remote)
	if err != nil {
		return nil, err
	}
	sizeBuffers(conn)
	t := &Client{
		conn:   conn,
		remote: remote,
		recvCh: make(chan []byte, 512),
		done:   make(chan struct{}),
	}
	go t.readLoop()
	return t, nil
}

func (t *Client) readLoop() {
	for {
		buf := bufPool.get()
		n, err := t.conn.Read(buf)
		if err != nil {
			bufPool.put(buf)
			close(t.recvCh)
			return
		}
		if n == 0 {
			bufPool.put(buf)
			continue
		}
		select {
		case t.recvCh <- buf[:n]:
		case <-t.done:
			bufPool.put(buf)
			return
		}
	}
}

// Release returns a received frame's buffer to the pool.
func (t *Client) Release(b []byte) { bufPool.put(b) }

// Send writes one datagram to the remote peer.
func (t *Client) Send(b []byte) error {
	if len(b) == 0 || len(b) > MaxDatagram {
		return errors.New("udp: datagram too large")
	}
	select {
	case <-t.done:
		return errClosed
	default:
	}
	_, err := t.conn.Write(b)
	return err
}

// Receive blocks until a datagram is available or the transport is closed.
func (t *Client) Receive() ([]byte, error) {
	b, ok := <-t.recvCh
	if !ok {
		return nil, errClosed
	}
	return b, nil
}

// Close shuts down the socket and unblocks Receive.
func (t *Client) Close() error {
	t.closeOnce.Do(func() { close(t.done) })
	return t.conn.Close()
}

// RemoteAddr returns the remote peer's address.
func (t *Client) RemoteAddr() string { return t.remote.String() }

// endpoint is a single peer's receive queue on the shared server socket.
type endpoint struct {
	remote   netip.AddrPort
	ch       chan []byte
	done     chan struct{}
	doneOnce sync.Once
}

func (ep *endpoint) closeDone() {
	ep.doneOnce.Do(func() { close(ep.done) })
}

// Server is a single UDP socket serving many clients. A background loop reads
// datagrams and demultiplexes them to per-peer endpoint queues.
type Server struct {
	conn *net.UDPConn
	addr *net.UDPAddr

	// mu guards eps, closed, onFirst and onNewPeer.
	mu  sync.Mutex
	eps map[peerKey]*endpoint

	// onFirst is invoked (from the read loop) for the first datagram from an
	// unknown address, before an endpoint or session is allocated. It may send
	// a stateless reply through reply; returning false drops the datagram and
	// leaves no state behind.
	onFirst func(remote netip.AddrPort, data []byte, reply func([]byte) error) bool

	// onNewPeer is invoked (from the read loop) after a first datagram is
	// admitted. It hands the caller a Transport bound to that peer; the caller
	// is expected to keep reading from it. If the callback returns false the
	// peer is ignored.
	onNewPeer func(remote netip.AddrPort, t transport.Transport) bool

	closed bool
}

// SetOnFirstDatagram installs the stateless admission hook used for the first
// datagram from an unknown remote address. reply writes directly to the remote
// without creating an endpoint. Returning false means the datagram was handled
// or dropped and must not allocate session state.
func (s *Server) SetOnFirstDatagram(fn func(remote netip.AddrPort, data []byte, reply func([]byte) error) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onFirst = fn
}

// SetOnNewPeer installs the callback used to admit new peers. It must be
// called before the first datagram is expected.
func (s *Server) SetOnNewPeer(fn func(remote netip.AddrPort, t transport.Transport) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onNewPeer = fn
}

// Listen binds a UDP socket on addr, e.g. "0.0.0.0:4433".
func Listen(addr string) (*Server, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	sizeBuffers(conn)
	s := &Server{conn: conn, addr: conn.LocalAddr().(*net.UDPAddr), eps: make(map[peerKey]*endpoint)}
	go s.readLoop()
	s.SetOnNewPeer(nil)
	return s, nil
}

func (s *Server) readLoop() {
	for {
		buf := bufPool.get()
		n, remote, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return // socket closed
		}
		if n == 0 {
			bufPool.put(buf)
			continue
		}
		s.dispatch(remote, buf[:n])
	}
}

// dispatch routes one datagram to its endpoint or a new session. For an
// unknown remote the stateless onFirst hook runs before any endpoint or
// session allocation; only an admitted datagram creates state.
func (s *Server) dispatch(remote netip.AddrPort, buf []byte) {
	key := makePeerKey(remote)
	s.mu.Lock()
	ep, known := s.eps[key]
	closed := s.closed
	firstFn := s.onFirst
	s.mu.Unlock()
	if !known {
		if closed {
			bufPool.put(buf)
			return
		}
		if firstFn != nil {
			reply := func(b []byte) error { return s.SendTo(remote, b) }
			if !firstFn(remote, buf, reply) {
				bufPool.put(buf)
				return
			}
		}
		ep = &endpoint{remote: remote, ch: make(chan []byte, 512), done: make(chan struct{})}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			bufPool.put(buf)
			return
		}
		s.eps[key] = ep
		onNew := s.onNewPeer
		s.mu.Unlock()
		t := &endpointTransport{srv: s, remote: remote, ep: ep}
		if onNew == nil || !onNew(remote, t) {
			// Rejected: drop and remove.
			s.mu.Lock()
			if s.eps[key] == ep {
				delete(s.eps, key)
			}
			s.mu.Unlock()
			ep.closeDone()
			bufPool.put(buf)
			return
		}
	}
	select {
	case ep.ch <- buf:
	case <-ep.done:
		bufPool.put(buf)
	}
}

// SendTo writes a datagram to the given peer.
func (s *Server) SendTo(remote netip.AddrPort, b []byte) error {
	if len(b) == 0 || len(b) > MaxDatagram {
		return errors.New("udp: datagram too large")
	}
	_, err := s.conn.WriteToUDPAddrPort(b, remote)
	return err
}

// Release returns a received frame's buffer to the pool.
func (s *Server) Release(b []byte) { bufPool.put(b) }

// Addr returns the address the server is bound to.
func (s *Server) Addr() *net.UDPAddr { return s.addr }

// Close closes the socket and all endpoint queues.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	eps := s.eps
	s.eps = make(map[peerKey]*endpoint)
	s.mu.Unlock()
	for _, ep := range eps {
		ep.closeDone()
	}
	return s.conn.Close()
}

// endpointTransport adapts one peer of a Server to the transport.Transport
// interface so the session layer is identical to the client's.
type endpointTransport struct {
	srv    *Server
	remote netip.AddrPort
	ep     *endpoint
	mu     sync.Mutex
	closed bool
}

func (t *endpointTransport) Send(b []byte) error {
	return t.srv.SendTo(t.remote, b)
}

func (t *endpointTransport) Receive() ([]byte, error) {
	select {
	case b, ok := <-t.ep.ch:
		if !ok {
			return nil, errClosed
		}
		return b, nil
	case <-t.ep.done:
		return nil, errClosed
	}
}

func (t *endpointTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	s := t.srv
	s.mu.Lock()
	if s.eps[makePeerKey(t.remote)] == t.ep {
		delete(s.eps, makePeerKey(t.remote))
	}
	s.mu.Unlock()
	t.ep.closeDone()
	return nil
}

// RemoteAddr returns the remote peer's address.
func (t *endpointTransport) RemoteAddr() string { return t.remote.String() }

// Release returns a received frame's buffer to the server's pool.
func (t *endpointTransport) Release(b []byte) { t.srv.Release(b) }
