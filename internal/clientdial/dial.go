// Package clientdial builds the client's transport dialer from configuration.
//
// It is shared by the CLI client and the Android mobile bridge so both apply
// the same explicit-selector semantics and Happy Eyeballs rotation.
package clientdial

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/aa-blinov/vibe-vpn/internal/config"
	"github.com/aa-blinov/vibe-vpn/internal/transport"
	"github.com/aa-blinov/vibe-vpn/internal/transport/rawtcp"
	"github.com/aa-blinov/vibe-vpn/internal/transport/tlsx"
	"github.com/aa-blinov/vibe-vpn/internal/transport/udp"
)

// Plan lists the carriers Dial will try, in order, for a client config. An
// explicit transport selector picks exactly that carrier; an empty selector
// keeps the legacy chain: TLS (when configured), raw, UDP.
func Plan(cc *config.Client) []string {
	sel := cc.Transport
	plan := []string{}
	if (sel == "" || sel == "tls") && cc.TLS != nil {
		plan = append(plan, "tls")
	}
	if (sel == "" || sel == "raw") && cc.RawServer != "" {
		plan = append(plan, "raw")
	}
	if sel == "" || sel == "udp" {
		if UDPAddr(cc) != "" {
			plan = append(plan, "udp")
		}
	}
	return plan
}

// UDPAddr is the UDP endpoint: udp_server when set, otherwise server.
func UDPAddr(cc *config.Client) string {
	if cc.UDPServer != "" {
		return cc.UDPServer
	}
	return cc.Server
}

// HappyEyeballsDelay is the stagger between transport dial attempts. It is a
// variable so tests can shorten it.
var HappyEyeballsDelay = 250 * time.Millisecond

// Dial returns a dialer that tries the configured transports and the reset
// callback that restores primary order after a completed handshake.
func Dial(cc *config.Client, logger *log.Logger) (func() (transport.Transport, error), func(), error) {
	var dialers []func() (transport.Transport, error)

	want := func(name string) bool {
		for _, n := range Plan(cc) {
			if n == name {
				return true
			}
		}
		return false
	}

	if want("tls") {
		d, err := TLSDialer(cc, logger)
		if err != nil {
			return nil, nil, err
		}
		dialers = append(dialers, d)
	}
	if want("raw") {
		rs := cc.RawServer
		logger.Printf("raw transport fallback to %s (obfs4-style, no TLS)", rs)
		dialers = append(dialers, func() (transport.Transport, error) {
			return rawtcp.Dial(rs)
		})
	}
	if want("udp") {
		srv := UDPAddr(cc)
		if srv != "" {
			logger.Printf("udp transport fallback to %s", srv)
			dialers = append(dialers, func() (transport.Transport, error) {
				return udp.Dial(srv)
			})
		}
	}
	if len(dialers) == 0 {
		return nil, nil, fmt.Errorf("client: no transport configured (set tls, raw_server or server)")
	}

	dial, reset := RotatingDialer(dialers, logger)
	return dial, reset, nil
}

type dialResult struct {
	idx int
	t   transport.Transport
	err error
}

// RotatingDialer returns a dial function that tries the configured transports
// in order, but advances the starting point after each connection it hands
// out. If a dial succeeds and the subsequent session handshake fails, the next
// call tries the following carrier instead of retrying the broken one forever.
// The reset callback restores the primary order after a completed handshake.
func RotatingDialer(dialers []func() (transport.Transport, error), logger *log.Logger) (func() (transport.Transport, error), func()) {
	next := 0
	dial := func() (transport.Transport, error) {
		if len(dialers) == 0 {
			return nil, errors.New("client: no transport configured")
		}
		start := next
		results := make(chan dialResult, len(dialers))
		launched, received := 0, 0
		launch := func(offset int) {
			i := (start + offset) % len(dialers)
			launched++
			go func() {
				t, err := dialers[i]()
				results <- dialResult{idx: i, t: t, err: err}
			}()
		}
		launch(0)
		nextToLaunch := 1
		delay := HappyEyeballsDelay
		timer := time.NewTimer(delay)
		defer timer.Stop()
		timerC := timer.C
		var lastErr error
		for {
			select {
			case r := <-results:
				received++
				if r.err == nil {
					next = (r.idx + 1) % len(dialers)
					if pending := launched - received; pending > 0 {
						// Losers that connect later are closed so no
						// half-open carrier is leaked.
						go func(pending int) {
							for i := 0; i < pending; i++ {
								rr := <-results
								if rr.t != nil {
									_ = rr.t.Close()
								}
							}
						}(pending)
					}
					return r.t, nil
				}
				lastErr = r.err
				if logger != nil {
					logger.Printf("transport attempt failed: %v", r.err)
				}
				if received == len(dialers) {
					return nil, lastErr
				}
				if nextToLaunch < len(dialers) {
					launch(nextToLaunch)
					nextToLaunch++
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(delay)
				}
			case <-timerC:
				if nextToLaunch < len(dialers) {
					launch(nextToLaunch)
					nextToLaunch++
					if nextToLaunch < len(dialers) {
						timer.Reset(delay)
					} else {
						timerC = nil
					}
				} else {
					timerC = nil
				}
			}
		}
	}
	reset := func() { next = 0 }
	return dial, reset
}

// TLSDialer builds the TLS transport dialer for the client.
func TLSDialer(cc *config.Client, logger *log.Logger) (func() (transport.Transport, error), error) {
	var roots *x509.CertPool
	insecure := false
	if cc.TLS.CA != "" {
		pool, err := tlsx.LoadCertPool(cc.TLS.CA)
		if err != nil {
			return nil, fmt.Errorf("tls.ca: %w", err)
		}
		roots = pool
	} else {
		insecure = cc.TLS.Insecure
	}
	serverName := cc.TLS.ServerName
	if serverName == "" {
		host, _, err := net.SplitHostPort(cc.Server)
		if err != nil {
			return nil, fmt.Errorf("server address: %w", err)
		}
		serverName = host
	}
	if roots == nil && !insecure {
		return nil, fmt.Errorf("tls: set ca or insecure=true")
	}
	if logger != nil {
		logger.Printf("tls transport to %s (sni %s)", cc.Server, serverName)
	}
	fp := cc.TLS.Fingerprint
	if fp == "" {
		fp = "chrome"
	}
	return func() (transport.Transport, error) {
		return tlsx.Dial(cc.Server, serverName, roots, insecure, fp)
	}, nil
}
