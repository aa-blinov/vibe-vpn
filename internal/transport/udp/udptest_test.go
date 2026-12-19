package udp

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aa-blinov/vibe-vpn/internal/transport"
)

func TestLoopbackRoundtrip(t *testing.T) {
	srv, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Log("server addr", srv.Addr())
	got := make(chan string, 1)
	srv.SetOnNewPeer(func(remote netip.AddrPort, tr transport.Transport) bool {
		go func() {
			b, err := tr.Receive()
			if err != nil {
				got <- "recv err: " + err.Error()
				return
			}
			if err := tr.Send([]byte("pong:" + string(b))); err != nil {
				got <- "send err: " + err.Error()
				return
			}
			got <- "recv:" + string(b)
		}()
		return true
	})
	c, err := Dial(srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Log("client dialed", c.RemoteAddr())
	if err := c.Send([]byte("ping")); err != nil {
		t.Fatal("client send:", err)
	}
	select {
	case msg := <-got:
		t.Log("server said", msg)
	case <-time.After(3 * time.Second):
		t.Fatal("server timeout")
	}
	rb, err := c.Receive()
	if err != nil {
		t.Fatal("client receive:", err)
	}
	t.Log("client got", string(rb))
	c.Close()
	srv.Close()
}

// TestFirstDatagramRejectedIsStateless verifies the admission hook runs before
// any endpoint exists, can reply directly (cookie challenge) and leaves no
// map entry or peer callback when it rejects the datagram.
func TestFirstDatagramRejectedIsStateless(t *testing.T) {
	srv, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	var newPeerCalls atomic.Int32
	echoed := make(chan string, 1)
	srv.SetOnFirstDatagram(func(_ netip.AddrPort, data []byte, reply func([]byte) error) bool {
		if string(data) == "challenge-me" || string(data) == "challenge-me-again" {
			if err := reply([]byte("cookie-challenge")); err != nil {
				t.Errorf("reply: %v", err)
			}
			return false
		}
		return true
	})
	srv.SetOnNewPeer(func(_ netip.AddrPort, tr transport.Transport) bool {
		newPeerCalls.Add(1)
		go func() {
			b, err := tr.Receive()
			if err != nil {
				echoed <- "err: " + err.Error()
				return
			}
			_ = tr.Send([]byte("pong:" + string(b)))
			echoed <- "recv:" + string(b)
		}()
		return true
	})

	c, err := Dial(srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	checkClean := func(step string) {
		t.Helper()
		srv.mu.Lock()
		eps := len(srv.eps)
		srv.mu.Unlock()
		if eps != 0 {
			t.Fatalf("%s: server kept %d endpoint(s)", step, eps)
		}
		if n := newPeerCalls.Load(); n != 0 {
			t.Fatalf("%s: onNewPeer called %d time(s)", step, n)
		}
	}

	// First rejected datagram: challenge arrives, no state is allocated.
	if err := c.Send([]byte("challenge-me")); err != nil {
		t.Fatal(err)
	}
	rb, err := c.Receive()
	if err != nil {
		t.Fatal(err)
	}
	if string(rb) != "cookie-challenge" {
		t.Fatalf("reply = %q, want cookie-challenge", rb)
	}
	checkClean("first rejection")

	// Same address again: still unknown, so the hook runs again and no state
	// exists between datagrams.
	if err := c.Send([]byte("challenge-me-again")); err != nil {
		t.Fatal(err)
	}
	rb, err = c.Receive()
	if err != nil {
		t.Fatal(err)
	}
	if string(rb) != "cookie-challenge" {
		t.Fatalf("second reply = %q, want cookie-challenge", rb)
	}
	checkClean("second rejection")

	// An admitted datagram finally creates the endpoint and reaches the peer.
	if err := c.Send([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-echoed:
		if got != "recv:hello" {
			t.Fatalf("server callback got %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("admitted datagram never reached onNewPeer")
	}
	rb, err = c.Receive()
	if err != nil {
		t.Fatal(err)
	}
	if string(rb) != "pong:hello" {
		t.Fatalf("echo = %q, want pong:hello", rb)
	}
	if n := newPeerCalls.Load(); n != 1 {
		t.Fatalf("onNewPeer calls = %d, want 1", n)
	}
	srv.mu.Lock()
	eps := len(srv.eps)
	srv.mu.Unlock()
	if eps != 1 {
		t.Fatalf("server endpoints = %d, want 1", eps)
	}
}

// TestFirstDatagramFloodKeepsNoEndpoints fires many rejected first datagrams
// through the real UDP read loop and checks that the endpoint map stays empty
// and no peer callback runs until one datagram is finally admitted.
func TestFirstDatagramFloodKeepsNoEndpoints(t *testing.T) {
	srv, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	var firstCalls atomic.Int32
	var newPeerCalls atomic.Int32
	got := make(chan string, 1)
	srv.SetOnFirstDatagram(func(_ netip.AddrPort, data []byte, reply func([]byte) error) bool {
		firstCalls.Add(1)
		if len(data) > 0 && data[0] == 'c' {
			_ = reply([]byte("challenge"))
			return false
		}
		return true
	})
	srv.SetOnNewPeer(func(_ netip.AddrPort, tr transport.Transport) bool {
		newPeerCalls.Add(1)
		go func() {
			b, err := tr.Receive()
			if err != nil {
				got <- "err: " + err.Error()
				return
			}
			got <- string(b)
		}()
		return true
	})

	const clients = 4
	const per = 250
	const total = clients * per
	cs := make([]*Client, 0, clients)
	for i := 0; i < clients; i++ {
		c, err := Dial(srv.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		cs = append(cs, c)
	}
	var wg sync.WaitGroup
	for _, c := range cs {
		wg.Add(1)
		go func(c *Client) {
			defer wg.Done()
			payload := []byte("challenge")
			for i := 0; i < per; i++ {
				if err := c.Send(payload); err != nil {
					t.Errorf("send: %v", err)
					return
				}
			}
		}(c)
	}
	wg.Wait()
	deadline := time.Now().Add(5 * time.Second)
	for firstCalls.Load() < total {
		if time.Now().After(deadline) {
			t.Fatalf("server processed %d/%d first datagrams", firstCalls.Load(), total)
		}
		time.Sleep(2 * time.Millisecond)
	}
	srv.mu.Lock()
	eps := len(srv.eps)
	srv.mu.Unlock()
	if eps != 0 || newPeerCalls.Load() != 0 {
		t.Fatalf("rejected flood left state: endpoints=%d onNewPeer=%d", eps, newPeerCalls.Load())
	}

	// The same server still admits a real first datagram afterwards.
	if err := cs[0].Send([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-got:
		if msg != "hello" {
			t.Fatalf("admitted payload = %q, want hello", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("admitted datagram did not reach onNewPeer")
	}
	if n := newPeerCalls.Load(); n < 1 {
		t.Fatalf("onNewPeer calls = %d, want 1", n)
	}
}
