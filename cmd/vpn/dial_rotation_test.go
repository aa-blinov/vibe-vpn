package main

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aa-blinov/vibe-vpn/internal/clientdial"
	"github.com/aa-blinov/vibe-vpn/internal/transport"
)

type fakeTransport struct {
	id      string
	closed  atomic.Bool
	onClose func()
}

func (f *fakeTransport) Send([]byte) error        { return nil }
func (f *fakeTransport) Receive() ([]byte, error) { return nil, errors.New("fake: closed") }
func (f *fakeTransport) Close() error {
	f.closed.Store(true)
	if f.onClose != nil {
		f.onClose()
	}
	return nil
}

func TestRotatingDialerFailsOverAfterHandshakeFailure(t *testing.T) {
	mk := func(id string, err error) func() (transport.Transport, error) {
		return func() (transport.Transport, error) {
			if err != nil {
				return nil, err
			}
			return &fakeTransport{id: id}, nil
		}
	}
	dial, reset := clientdial.RotatingDialer([]func() (transport.Transport, error){
		mk("tls", nil),
		mk("raw", errors.New("raw unreachable")),
		mk("udp", nil),
	}, nil)

	// First dial: primary TLS.
	tr, err := dial()
	if err != nil || tr.(*fakeTransport).id != "tls" {
		t.Fatalf("first dial: %v %v", tr, err)
	}
	// The TLS handshake failed outside the dialer; the next attempt must
	// skip the broken TLS, fail raw, and land on UDP.
	tr, err = dial()
	if err != nil || tr.(*fakeTransport).id != "udp" {
		t.Fatalf("after TLS failure: got %v err %v, want udp", tr, err)
	}
	// Rotation wraps back to TLS once the list has been cycled.
	tr, err = dial()
	if err != nil || tr.(*fakeTransport).id != "tls" {
		t.Fatalf("after wrap: got %v err %v, want tls", tr, err)
	}
	// A completed handshake resets preference to the primary carrier.
	reset()
	tr, err = dial()
	if err != nil || tr.(*fakeTransport).id != "tls" {
		t.Fatalf("after reset: got %v err %v, want tls", tr, err)
	}
}

// TestRotatingDialerHappyEyeballsStaggersAndClosesLoser pins the parallel race:
// a slow primary does not block the secondary, which is launched after the
// delay and wins; when the primary connects later it is closed, not leaked.
func TestRotatingDialerHappyEyeballsStaggersAndClosesLoser(t *testing.T) {
	old := clientdial.HappyEyeballsDelay
	clientdial.HappyEyeballsDelay = 20 * time.Millisecond
	t.Cleanup(func() { clientdial.HappyEyeballsDelay = old })

	primaryStarted := make(chan struct{})
	releasePrimary := make(chan struct{})
	primaryClosed := make(chan struct{})
	var once sync.Once
	var secondCalled atomic.Int32
	dial, _ := clientdial.RotatingDialer([]func() (transport.Transport, error){
		func() (transport.Transport, error) {
			close(primaryStarted)
			<-releasePrimary
			return &fakeTransport{id: "tls", onClose: func() { once.Do(func() { close(primaryClosed) }) }}, nil
		},
		func() (transport.Transport, error) {
			secondCalled.Add(1)
			return &fakeTransport{id: "udp"}, nil
		},
	}, nil)

	start := time.Now()
	tr, err := dial()
	if err != nil || tr.(*fakeTransport).id != "udp" {
		t.Fatalf("winner = %v err %v, want udp", tr, err)
	}
	if time.Since(start) < clientdial.HappyEyeballsDelay {
		t.Fatalf("secondary launched too early: %v", time.Since(start))
	}
	if secondCalled.Load() != 1 {
		t.Fatalf("secondary dial calls = %d, want 1", secondCalled.Load())
	}
	select {
	case <-primaryStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("primary was never started")
	}
	close(releasePrimary)
	select {
	case <-primaryClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("losing transport was not closed")
	}
	if tr.(*fakeTransport).closed.Load() {
		t.Fatal("winning transport was closed")
	}
}

// TestRotatingDialerHappyEyeballsFastPrimaryWins verifies that a primary
// that connects before the stagger delay wins alone and never spawns the
// secondary dialer.
func TestRotatingDialerHappyEyeballsFastPrimaryWins(t *testing.T) {
	old := clientdial.HappyEyeballsDelay
	clientdial.HappyEyeballsDelay = time.Second
	t.Cleanup(func() { clientdial.HappyEyeballsDelay = old })

	var secondCalled atomic.Int32
	dial, _ := clientdial.RotatingDialer([]func() (transport.Transport, error){
		func() (transport.Transport, error) { return &fakeTransport{id: "tls"}, nil },
		func() (transport.Transport, error) {
			secondCalled.Add(1)
			return &fakeTransport{id: "udp"}, nil
		},
	}, nil)
	tr, err := dial()
	if err != nil || tr.(*fakeTransport).id != "tls" {
		t.Fatalf("winner = %v err %v, want tls", tr, err)
	}
	if got := secondCalled.Load(); got != 0 {
		t.Fatalf("secondary dials = %d, want 0", got)
	}
}

// TestRotatingDialerHappyEyeballsErrorStartsNextImmediately makes sure a
// failed dial accelerates the race instead of waiting out the stagger timer.
func TestRotatingDialerHappyEyeballsErrorStartsNextImmediately(t *testing.T) {
	old := clientdial.HappyEyeballsDelay
	clientdial.HappyEyeballsDelay = 5 * time.Second
	t.Cleanup(func() { clientdial.HappyEyeballsDelay = old })

	start := time.Now()
	dial, _ := clientdial.RotatingDialer([]func() (transport.Transport, error){
		func() (transport.Transport, error) { return nil, errors.New("tls blocked") },
		func() (transport.Transport, error) { return &fakeTransport{id: "udp"}, nil },
	}, nil)
	tr, err := dial()
	if err != nil || tr.(*fakeTransport).id != "udp" {
		t.Fatalf("winner = %v err %v, want udp", tr, err)
	}
	if elapsed := time.Since(start); elapsed >= clientdial.HappyEyeballsDelay/2 {
		t.Fatalf("next carrier was delayed by %v after an immediate error", elapsed)
	}
}

func TestRotatingDialerAllFail(t *testing.T) {
	dial, _ := clientdial.RotatingDialer([]func() (transport.Transport, error){
		func() (transport.Transport, error) { return nil, errors.New("a") },
		func() (transport.Transport, error) { return nil, errors.New("b") },
	}, nil)
	if _, err := dial(); err == nil {
		t.Fatal("expected an error when every transport fails to dial")
	}
}
