//go:build windows

package tun

import (
	"errors"
	"fmt"
	"sync"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
)

// errClosed is returned by ReadPacket/WritePacket once Close has run.
var errClosed = errors.New("tun: device closed")

// wintunDevice is a Wintun adapter session. Wintun is the TUN driver from the
// WireGuard project, loaded as wintun.dll at runtime (no cgo).
//
// mu serializes every session API call (Receive/Release/Allocate/Send/End/
// Close) and guards closed and active. It must NOT be held while waiting
// on the read event: WritePacket is the path that delivers downloaded
// packets into the TUN, and holding mu during the wait serialized it
// behind up to 50ms per packet, collapsing throughput and delaying TLS
// handshakes by seconds.
//
// Close is still safe against an in-flight reader: it sets closed under
// mu, then waits on active (each ReadPacket registered before closed
// was set; no new registration can happen after), and only then calls
// Session.End and Adapter.Close. The reader checks closed, and its
// event wait is sliced to 50ms so Close finishes promptly.
type wintunDevice struct {
	adapter *wintun.Adapter
	session wintun.Session
	name    string

	mu     sync.Mutex
	closed bool
	active sync.WaitGroup
}

// Open creates a Wintun adapter and starts a packet session. The MTU is
// applied later via the routing layer (netsh), as Wintun does not expose an
// MTU setter.
func Open(name string, _ int) (Device, error) {
	if name == "" {
		name = "vibe-vpn"
	}
	adapter, err := wintun.CreateAdapter(name, "VibeVPN", nil)
	if err != nil {
		return nil, fmt.Errorf("tun: create wintun adapter: %w", err)
	}
	session, err := adapter.StartSession(0x400000) // 4 MiB ring
	if err != nil {
		_ = adapter.Close()
		return nil, fmt.Errorf("tun: start wintun session: %w", err)
	}
	return &wintunDevice{adapter: adapter, session: session, name: name}, nil
}

func (d *wintunDevice) Name() string { return d.name }

func (d *wintunDevice) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	d.mu.Unlock()

	// Let in-flight ReadPacket calls notice closed and leave before
	// touching the session/adapter.
	d.active.Wait()

	d.mu.Lock()
	defer d.mu.Unlock()
	d.session.End()
	return d.adapter.Close()
}

func (d *wintunDevice) ReadPacket() ([]byte, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, errClosed
	}
	d.active.Add(1)
	d.mu.Unlock()
	defer d.active.Done()

	for {
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			return nil, errClosed
		}
		pkt, err := d.session.ReceivePacket()
		if err == nil {
			// Wintun ring buffers must be released before the next
			// ReceivePacket, so the packet is copied out.
			cp := append([]byte(nil), pkt...)
			d.session.ReleaseReceivePacket(pkt)
			d.mu.Unlock()
			return cp, nil
		}
		if !errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			d.mu.Unlock()
			return nil, err
		}
		// The ring is empty: WintunReceivePacket does not block, it
		// reports ERROR_NO_MORE_ITEMS. Wait for the driver to signal
		// a queued packet instead of surfacing a fatal-looking error
		// on the very first call.
		ev := d.session.ReadWaitEvent()
		d.mu.Unlock()

		// Wait WITHOUT mu so WritePacket keeps flowing; sliced so a
		// Close is noticed promptly. Close cannot end the session
		// until this ReadPacket returns (active wait), so ev stays
		// valid for the wait.
		res, werr := windows.WaitForSingleObject(ev, 50)
		if werr != nil {
			return nil, werr
		}
		if res == windows.WAIT_FAILED {
			return nil, errors.New("tun: wait for read event failed")
		}
		// WAIT_TIMEOUT loops back (re-checking closed); WAIT_OBJECT_0
		// loops back to ReceivePacket.
	}
}

func (d *wintunDevice) WritePacket(b []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errClosed
	}
	pkt, err := d.session.AllocateSendPacket(len(b))
	if err != nil {
		return err
	}
	copy(pkt, b)
	d.session.SendPacket(pkt)
	return nil
}
