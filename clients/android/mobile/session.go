// Package mobile exposes the vibe-vpn client session to Android through
// gomobile bind. The Kotlin/Java VpnService owns the Android VPN consent,
// routing, DNS and TUN device creation; this package wraps the existing
// descriptor as a tun.Device, loads the client YAML, dials the configured
// carriers and runs the same session loop as the desktop client.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/aa-blinov/vibe-vpn/internal/clientdial"
	"github.com/aa-blinov/vibe-vpn/internal/config"
	"github.com/aa-blinov/vibe-vpn/internal/crypto"
	"github.com/aa-blinov/vibe-vpn/internal/framing"
	"github.com/aa-blinov/vibe-vpn/internal/session"
	"github.com/aa-blinov/vibe-vpn/internal/transport"
	"github.com/aa-blinov/vibe-vpn/internal/tun"
)

// logBuffer keeps the recent client log lines for the Android UI. It is safe
// for concurrent writes from the session run loop and reads from status polls.
type logBuffer struct {
	mu    sync.Mutex
	lines []string
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, line := range strings.Split(strings.TrimRight(string(p), "\r\n"), "\n") {
		if line == "" {
			continue
		}
		b.lines = append(b.lines, line)
	}
	if len(b.lines) > 400 {
		b.lines = append([]string(nil), b.lines[len(b.lines)-400:]...)
	}
	return len(p), nil
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Join(b.lines, "\n")
}

// Session is one running mobile client. Its methods are safe to call from
// status-polling threads while the session loop runs.
type Session struct {
	client *session.Client
	iface  tun.Device
	logs   *logBuffer

	cancel context.CancelFunc
	done   chan struct{}

	mu           sync.Mutex
	running      bool
	connected    bool
	configuredIP string
	ip           string
	gw           string
	prefix       int
	ip6          string
	gw6          string
	prefix6      int
	runErr       string
}

type configSummary struct {
	ClientIP   string   `json:"client_ip"`
	MTU        int      `json:"mtu"`
	Transport  string   `json:"transport,omitempty"`
	Transports []string `json:"transports"`
	Server     string   `json:"server"`
}

// DescribeConfig parses and validates the client YAML for the Android
// VpnService. VpnService.Builder needs the tunnel address and MTU before the
// session handshake, so client_ip is mandatory on Android.
func DescribeConfig(configYAML string) (string, error) {
	f, err := config.Parse([]byte(configYAML))
	if err != nil {
		return "", err
	}
	if f.Client == nil {
		return "", errors.New("mobile: config file has no client section")
	}
	cc := f.Client
	if err := cc.Validate(); err != nil {
		return "", err
	}
	if err := requireClientIP(cc); err != nil {
		return "", err
	}
	out := configSummary{
		ClientIP:   cc.ClientIP,
		MTU:        cc.MTU,
		Transport:  cc.Transport,
		Transports: clientdial.Plan(cc),
		Server:     cc.Server,
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func requireClientIP(cc *config.Client) error {
	if cc.ClientIP == "" {
		return errors.New("mobile: client_ip is required on Android: VpnService must add the tunnel address before the handshake")
	}
	ip := net.ParseIP(cc.ClientIP)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("mobile: client_ip %q is not a valid IPv4 address", cc.ClientIP)
	}
	return nil
}

// Start validates the YAML, takes ownership of tunFD on success and starts the
// session loop. Each call to Start consumes one TUN descriptor on success; on
// error the caller still owns tunFD. passphrase decrypts private_key_encrypted
// when present (empty for plaintext private_key).
func Start(configYAML string, passphrase string, tunFD int, tunName string) (*Session, error) {
	f, err := config.Parse([]byte(configYAML))
	if err != nil {
		return nil, err
	}
	if f.Client == nil {
		return nil, errors.New("mobile: config file has no client section")
	}
	cc := f.Client
	if err := cc.Validate(); err != nil {
		return nil, err
	}
	if err := requireClientIP(cc); err != nil {
		return nil, err
	}

	var priv []byte
	if cc.PrivateKeyEncrypted != "" {
		if passphrase == "" {
			return nil, errors.New("mobile: encrypted private key requires a passphrase")
		}
		priv, err = crypto.DecryptKey(cc.PrivateKeyEncrypted, passphrase)
	} else {
		priv, err = crypto.DecodeKey(cc.PrivateKey)
	}
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	kp, err := crypto.KeypairFromPrivate(priv)
	if err != nil {
		return nil, err
	}
	serverPub, err := crypto.DecodeKey(cc.ServerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("server_public_key: %w", err)
	}
	clientIP := net.ParseIP(cc.ClientIP)

	logs := &logBuffer{}
	logger := log.New(logs, "vibe-vpn-android ", log.LstdFlags)
	if cc.Desync != nil && cc.Desync.Enabled {
		logger.Printf("warning: DPI desync is not supported on Android yet; ignoring desync section")
	}
	if cc.SetupRouting {
		logger.Printf("note: setup_routing is managed by Android VpnService; ignoring the config flag")
	}

	shp := shaping(cc.Shaping)
	dial, onConnected, err := clientdial.Dial(cc, logger)
	if err != nil {
		return nil, err
	}
	client := session.NewClient(session.ClientConfig{
		Dial: func() (transport.Transport, error) {
			t, err := dial()
			if err != nil {
				return nil, err
			}
			return framing.Jitter(t, shp.Jitter), nil
		},
		Keypair:           kp,
		ServerPublic:      serverPub,
		MTU:               cc.MTU,
		Keepalive:         time.Duration(cc.Keepalive) * time.Second,
		SessionTimeout:    time.Duration(cc.SessionTimeout) * time.Second,
		HandshakeTimeout:  time.Duration(config.DefaultHandshakeTimeout) * time.Second,
		RekeyAfterPackets: cc.RekeyAfterPackets,
		RekeyAfterTime:    time.Duration(cc.RekeyAfterSeconds) * time.Second,
		ClientIP:          clientIP,
		Shaping:           shp,
		Log:               logger,
		OnConnected:       onConnected,
	})

	iface, err := tun.OpenFD(tunFD, tunName)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{
		client:       client,
		iface:        iface,
		logs:         logs,
		cancel:       cancel,
		done:         make(chan struct{}),
		running:      true,
		configuredIP: clientIP.String(),
	}
	go func() {
		defer close(s.done)
		err := client.Run(ctx, iface, func(a session.Assignment) {
			s.onAssign(a)
		})
		_ = iface.Close()
		s.mu.Lock()
		s.running = false
		s.connected = false
		if err != nil && ctx.Err() == nil {
			s.runErr = err.Error()
			_, _ = logs.Write([]byte("session exited: " + err.Error() + "\n"))
		}
		s.mu.Unlock()
	}()
	return s, nil
}

func (s *Session) onAssign(a session.Assignment) {
	loggerMsg := fmt.Sprintf("assigned %s/%d (gateway %s)", a.IP, a.Prefix, a.Gateway)
	if a.IP6 != nil {
		loggerMsg += fmt.Sprintf(" ipv6 %s/%d (gateway %s)", a.IP6, a.Prefix6, a.Gateway6)
	}
	_, _ = s.logs.Write([]byte(loggerMsg + "\n"))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.connected = true
	s.ip = a.IP.String()
	s.gw = a.Gateway.String()
	s.prefix = a.Prefix
	if a.IP6 != nil {
		s.ip6 = a.IP6.String()
		s.gw6 = a.Gateway6.String()
		s.prefix6 = a.Prefix6
	}
	if s.configuredIP != "" && s.configuredIP != s.ip {
		_, _ = s.logs.Write([]byte(fmt.Sprintf("warning: server assigned %s but the VpnService TUN is configured for %s\n", s.ip, s.configuredIP)))
	}
}

// Stop cancels the session, waits for the run loop to finish and closes the
// TUN descriptor. It is safe to call once more after the session exited.
func (s *Session) Stop() {
	if s == nil {
		return
	}
	s.cancel()
	<-s.done
}

// Logs returns the recent client log lines.
func (s *Session) Logs() string {
	if s == nil {
		return ""
	}
	return s.logs.String()
}

type statusJSON struct {
	Running      bool    `json:"running"`
	Connected    bool    `json:"connected"`
	ConfiguredIP string  `json:"configured_ip"`
	IP           string  `json:"ip,omitempty"`
	Gateway      string  `json:"gateway,omitempty"`
	Prefix       int     `json:"prefix,omitempty"`
	IP6          string  `json:"ip6,omitempty"`
	Gateway6     string  `json:"gateway6,omitempty"`
	Prefix6      int     `json:"prefix6,omitempty"`
	IPMismatch   bool    `json:"ip_mismatch"`
	RunError     string  `json:"run_error,omitempty"`
	TxPackets    uint64  `json:"tx_packets"`
	RxPackets    uint64  `json:"rx_packets"`
	TxBytes      uint64  `json:"tx_bytes"`
	RxBytes      uint64  `json:"rx_bytes"`
	Dropped      uint64  `json:"dropped"`
	Handshakes   uint64  `json:"handshakes"`
	Reconnects   uint64  `json:"reconnects"`
	Rekeys       uint64  `json:"rekeys"`
	Migrations   uint64  `json:"migrations"`
	RTTMs        float64 `json:"rtt_ms"`
	Raw          string  `json:"raw,omitempty"`
}

// Status returns the current session state as JSON for the Android UI.
func (s *Session) Status() string {
	if s == nil {
		return "{}"
	}
	st := s.client.Stats()
	s.mu.Lock()
	out := statusJSON{
		Running:      s.running,
		Connected:    s.connected,
		ConfiguredIP: s.configuredIP,
		IP:           s.ip,
		Gateway:      s.gw,
		Prefix:       s.prefix,
		IP6:          s.ip6,
		Gateway6:     s.gw6,
		Prefix6:      s.prefix6,
		RunError:     s.runErr,
	}
	s.mu.Unlock()
	out.IPMismatch = out.Connected && out.IP != "" && out.ConfiguredIP != "" && out.IP != out.ConfiguredIP
	out.TxPackets = st.PacketsSent.Load()
	out.RxPackets = st.PacketsReceived.Load()
	out.TxBytes = st.BytesSent.Load()
	out.RxBytes = st.BytesReceived.Load()
	out.Dropped = st.PacketsDropped.Load()
	out.Handshakes = st.Handshakes.Load()
	out.Reconnects = st.Reconnects.Load()
	out.Rekeys = st.Rekeys.Load()
	out.Migrations = st.Migrations.Load()
	out.RTTMs = float64(st.RTT().Microseconds()) / 1000.0
	out.Raw = st.Dump("client")
	b, err := json.Marshal(out)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func shaping(c config.Shaping) framing.Shaping {
	return framing.Shaping{
		Padding:           c.Padding,
		PadTo:             c.PadTo,
		Bucket:            c.Bucket,
		RandMax:           c.RandMax,
		DecoyInterval:     time.Duration(c.DecoyIntervalS) * time.Second,
		Jitter:            time.Duration(c.JitterMaxMs) * time.Millisecond,
		PacingBytesPerSec: int64(c.PacingMbps) * 1_000_000 / 8,
	}
}
