//go:build android || linux

package tun

import (
	"errors"
	"os"
	"sync"
)

// fdTun adapts an already-open TUN file descriptor (on Android, the fd
// returned by VpnService.Builder.establish) to the Device interface.
type fdTun struct {
	f      *os.File
	name   string
	closed sync.Once
}

// OpenFD wraps an existing TUN file descriptor. The caller transfers
// ownership: Close (or a failed OpenFD) closes the descriptor.
func OpenFD(fd int, name string) (Device, error) {
	if fd < 0 {
		return nil, errors.New("tun: invalid file descriptor")
	}
	if name == "" {
		name = "tun0"
	}
	return &fdTun{f: os.NewFile(uintptr(fd), name), name: name}, nil
}

func (t *fdTun) Name() string { return t.name }

func (t *fdTun) ReadPacket() ([]byte, error) {
	buf := make([]byte, 65536)
	n, err := t.f.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (t *fdTun) WritePacket(b []byte) error {
	_, err := t.f.Write(b)
	return err
}

func (t *fdTun) Close() error {
	var err error
	t.closed.Do(func() { err = t.f.Close() })
	return err
}
