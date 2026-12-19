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
// mu serializes every session call against Close. Wintun's session is not
// safe to end or the adapter to close while a reader is inside
// WintunReceivePacket/WintunGetReadWaitEvent: doing so crashed the process
// with an access violation (0xc0000005) in wintun.dll on shutdown, which
// under the Windows service showed up as exit code 1067 / unexpected
// termination and made SCM restart the service. ReadPacket holds mu during
// the short interruptible wait, so Close waits at most that slice and can
// never free the session under an active call.
type wintunDevice struct {
	adapter *wintun.Adapter
	session wintun.Session
	name    string

	mu     sync.Mutex
	closed bool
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
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	d.session.End()
	return d.adapter.Close()
}

func (d *wintunDevice) ReadPacket() ([]byte, error) {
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
		// reports ERROR_NO_MORE_ITEMS. Wait for the driver to signal a
		// queued packet instead of surfacing a fatal-looking error on
		// the very first call, which would kill the read loop before
		// any packet ever arrives.
		//
		// The wait is sliced (50ms) and done under mu: a shutdown can
		// then acquire mu in Close and end the session without freeing
		// it under an in-flight Wintun call.
		ev := d.session.ReadWaitEvent()
		res, werr := windows.WaitForSingleObject(ev, 50)
		d.mu.Unlock()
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
