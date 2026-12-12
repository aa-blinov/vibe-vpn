// Package dnsproxy is a transparent UDP DNS forwarder. The server binds it
// on the tunnel gateway address (e.g. 10.77.0.1:53): clients point their
// resolver at the gateway, queries arrive through the tunnel, and the proxy
// forwards each datagram to the configured upstream resolver from the
// server's own network namespace. No DNS parsing is involved — datagrams are
// relayed verbatim, so any query type (A/AAAA/SRV/...) works unchanged.
package dnsproxy

import (
	"errors"
	"net"
	"sync"
	"time"
)

const (
	defaultTimeout = 5 * time.Second
	maxDatagram    = 65535
	maxInFlight    = 512
)

// Server forwards DNS datagrams from listenAddr to upstream.
type Server struct {
	ln       *net.UDPConn
	upstream string
	timeout  time.Duration

	mu       sync.Mutex
	inFlight int
	done     chan struct{}
	once     sync.Once
}

// Listen starts a forwarder on listenAddr (e.g. "10.77.0.1:53") relaying to
// upstream (e.g. "1.1.1.1:53").
func Listen(listenAddr, upstream string) (*Server, error) {
	if upstream == "" {
		return nil, errors.New("dnsproxy: upstream is required")
	}
	ua, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	ln, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	s := &Server{ln: ln, upstream: upstream, timeout: defaultTimeout, done: make(chan struct{})}
	go s.loop()
	return s, nil
}

// Addr returns the bound address.
func (s *Server) Addr() string { return s.ln.LocalAddr().String() }

// Close stops the forwarder.
func (s *Server) Close() error {
	var err error
	s.once.Do(func() {
		close(s.done)
		err = s.ln.Close()
	})
	return err
}

func (s *Server) loop() {
	buf := make([]byte, maxDatagram)
	for {
		n, src, err := s.ln.ReadFromUDP(buf)
		if err != nil {
			return // closed
		}
		if !s.acquire() {
			continue // shed load rather than grow memory unboundedly
		}
		query := append([]byte(nil), buf[:n]...)
		go func() {
			defer s.release()
			s.forward(query, src)
		}()
	}
}

func (s *Server) acquire() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inFlight >= maxInFlight {
		return false
	}
	s.inFlight++
	return true
}

func (s *Server) release() {
	s.mu.Lock()
	s.inFlight--
	s.mu.Unlock()
}

func (s *Server) forward(query []byte, src *net.UDPAddr) {
	up, err := net.DialTimeout("udp", s.upstream, s.timeout)
	if err != nil {
		return
	}
	defer up.Close()
	_ = up.SetDeadline(time.Now().Add(s.timeout))
	if _, err := up.Write(query); err != nil {
		return
	}
	buf := make([]byte, maxDatagram)
	n, err := up.Read(buf)
	if err != nil {
		return
	}
	select {
	case <-s.done:
		return
	default:
	}
	_, _ = s.ln.WriteToUDP(buf[:n], src)
}
