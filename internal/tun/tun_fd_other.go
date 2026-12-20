//go:build !android && !linux

package tun

import "errors"

// OpenFD is only meaningful on Android; the stub keeps the bridge package
// buildable on every host Go target.
func OpenFD(fd int, name string) (Device, error) {
	return nil, errors.New("tun: OpenFD is only supported on Android and Linux")
}
