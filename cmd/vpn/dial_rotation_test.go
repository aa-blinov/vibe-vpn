package main

import (
	"errors"
	"testing"

	"github.com/aa-blinov/vibe-vpn/internal/transport"
)

type fakeTransport struct{ id string }

func (f *fakeTransport) Send([]byte) error        { return nil }
func (f *fakeTransport) Receive() ([]byte, error) { return nil, errors.New("fake: closed") }
func (f *fakeTransport) Close() error             { return nil }

func TestRotatingDialerFailsOverAfterHandshakeFailure(t *testing.T) {
	mk := func(id string, err error) func() (transport.Transport, error) {
		return func() (transport.Transport, error) {
			if err != nil {
				return nil, err
			}
			return &fakeTransport{id: id}, nil
		}
	}
	dial, reset := rotatingDialer([]func() (transport.Transport, error){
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

func TestRotatingDialerAllFail(t *testing.T) {
	dial, _ := rotatingDialer([]func() (transport.Transport, error){
		func() (transport.Transport, error) { return nil, errors.New("a") },
		func() (transport.Transport, error) { return nil, errors.New("b") },
	}, nil)
	if _, err := dial(); err == nil {
		t.Fatal("expected an error when every transport fails to dial")
	}
}
