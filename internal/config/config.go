// Package config loads and validates the YAML configuration for the vpn
// client and server.
package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"github.com/aa-blinov/vibe-vpn/internal/session"
)

// Defaults shared by both roles.
const (
	DefaultMTU              = 1280
	DefaultKeepalive        = 20  // seconds
	DefaultSessionTimeout   = 300 // seconds
	DefaultHandshakeTimeout = 10  // seconds
	DefaultStatsInterval    = 15  // seconds
	// DefaultRekeySeconds matches WireGuard's short-lived session cadence:
	// transport keys are rotated roughly every two minutes.
	DefaultRekeySeconds = 120
	// DefaultSubnet is the IPv4 tunnel subnet handed out when subnet is
	// unset. A /16 holds ~65k clients, comfortably above the default
	// max_sessions of 1024 (the old /24 default held only 253).
	DefaultSubnet = "10.77.0.0/16"
	// DefaultSubnet6 is the IPv6 ULA subnet handed out when subnet6 is unset.
	DefaultSubnet6 = "fd00:77::/64"
)

// Client is the client side configuration.
type Client struct {
	Server              string     `yaml:"server"`
	Transport           string     `yaml:"transport,omitempty"` // udp | tls | raw
	PrivateKey          string     `yaml:"private_key,omitempty"`
	PrivateKeyEncrypted string     `yaml:"private_key_encrypted,omitempty"` // passphrase-protected key blob
	ServerPublicKey     string     `yaml:"server_public_key"`
	MTU                 int        `yaml:"mtu"`
	ClientIP            string     `yaml:"client_ip,omitempty"`
	Keepalive           int        `yaml:"keepalive_interval,omitempty"`
	SessionTimeout      int        `yaml:"session_timeout,omitempty"`
	RekeyAfterPackets   uint64     `yaml:"rekey_after_packets,omitempty"`
	RekeyAfterSeconds   int        `yaml:"rekey_after_seconds,omitempty"`
	RawServer           string     `yaml:"raw_server,omitempty"` // optional obfs4-style TCP fallback (host:port)
	UDPServer           string     `yaml:"udp_server,omitempty"` // optional UDP endpoint (host:port); defaults to Server. Set this when the UDP listener sits on a different port than the TLS one (the generated server listens for UDP on :4433 while TLS is on :443).
	SetupRouting        bool       `yaml:"setup_routing"`
	SetupDNS            bool       `yaml:"setup_dns,omitempty"`   // point the system resolver at the tunnel gateway (requires setup_routing)
	KillSwitch          bool       `yaml:"kill_switch,omitempty"` // fail closed: block non-tunnel egress while enabled
	Metrics             string     `yaml:"metrics,omitempty"`     // loopback address for /metrics
	Ctl                 string     `yaml:"ctl,omitempty"`         // unix socket path for `vibe-vpn status`
	TLS                 *ClientTLS `yaml:"tls,omitempty"`
	Desync              *Desync    `yaml:"desync,omitempty"`
	Shaping             Shaping    `yaml:"shaping,omitempty"`
	Debug               string     `yaml:"debug,omitempty"`
	StatsInterval       int        `yaml:"stats_interval,omitempty"`
}

// Desync configures the zapret-based DPI desynchronization of the tunnel's
// own TCP flow. Two generations are supported: legacy zapret1 (nfqws on
// Linux via an nftables queue, winws on Windows via WinDivert) selected by
// dpi_desync/split_pos/fooling, and zapret2 (nfqws2 on Linux, winws2 on
// Windows) selected by strategy, a --lua-desync profile that needs the
// lua files in lua_dir. Strategy, when set, overrides the legacy fields.
// Requires root/Administrator and the zapret binary.
type Desync struct {
	Enabled   bool   `yaml:"enabled"`
	NFQWS     string `yaml:"nfqws"`
	Queue     int    `yaml:"queue,omitempty"`
	DPIDesync string `yaml:"dpi_desync,omitempty"`
	SplitPos  string `yaml:"split_pos,omitempty"`
	Fooling   string `yaml:"fooling,omitempty"`
	// Strategy is a zapret2 --lua-desync profile, e.g.
	// "multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda:optional=1".
	Strategy string `yaml:"strategy,omitempty"`
	// LuaDir holds zapret-lib.lua, zapret-antidpi.lua and optionally
	// blobs.lua for zapret2 strategies. Required when Strategy is set.
	LuaDir string `yaml:"lua_dir,omitempty"`
}

// ApplyDefaults fills in zero fields with sensible defaults.
func (d *Desync) ApplyDefaults() {
	if d.Queue == 0 {
		d.Queue = 0
	}
	if d.DPIDesync == "" {
		d.DPIDesync = "split2"
	}
	if d.SplitPos == "" {
		d.SplitPos = "2"
	}
}

// ClientTLS configures the TLS transport on the client.
type ClientTLS struct {
	ServerName  string `yaml:"server_name,omitempty"` // SNI / certificate name
	CA          string `yaml:"ca,omitempty"`          // PEM bundle of trusted server cert
	Insecure    bool   `yaml:"insecure,omitempty"`    // skip certificate verification
	Fingerprint string `yaml:"fingerprint,omitempty"` // chrome | firefox | legacy (default: browser mode)
}

// Server is the server side configuration.
type Server struct {
	Listen              string   `yaml:"listen"`
	Transport           string   `yaml:"transport,omitempty"` // udp | tls | raw
	PrivateKey          string   `yaml:"private_key,omitempty"`
	PrivateKeyEncrypted string   `yaml:"private_key_encrypted,omitempty"` // passphrase-protected key blob
	Interface           string   `yaml:"interface"`
	Subnet              string   `yaml:"subnet"`
	Subnet6             string   `yaml:"subnet6,omitempty"` // optional IPv6 ULA subnet for dual-stack tunnels (e.g. fd00:77::/64); empty disables IPv6
	DNS                 string   `yaml:"dns,omitempty"`     // upstream resolver host:port; when set, the server answers DNS on the tunnel gateway :53
	OutboundInterface   string   `yaml:"outbound_interface,omitempty"`
	NAT                 bool     `yaml:"nat"`
	Peers               []string `yaml:"peers,omitempty"`
	MTU                 int      `yaml:"mtu"`
	Keepalive           int      `yaml:"keepalive_interval,omitempty"`
	SessionTimeout      int      `yaml:"session_timeout,omitempty"`
	Metrics             string   `yaml:"metrics,omitempty"`      // loopback address for /metrics
	Ctl                 string   `yaml:"ctl,omitempty"`          // unix socket path for `vibe-vpn status`
	MaxSessions         int      `yaml:"max_sessions,omitempty"` // max concurrent clients (default 1024)
	// MaxPendingHandshakes caps unauthenticated handshakes (default 2048);
	// pending handshakes do not consume MaxSessions or tunnel addresses.
	MaxPendingHandshakes int        `yaml:"max_pending_handshakes,omitempty"`
	TLS                  *ServerTLS `yaml:"tls,omitempty"`
	Raw                  *ServerRaw `yaml:"raw,omitempty"` // optional obfs4-style TCP black hole
	Shaping              Shaping    `yaml:"shaping,omitempty"`
	Debug                string     `yaml:"debug,omitempty"`
	StatsInterval        int        `yaml:"stats_interval,omitempty"`
}

// ServerRaw configures the optional bare-TCP (obfs4-style) listener. When
// present it runs in addition to any TLS/UDP listener, so clients can fall back
// between transports.
type ServerRaw struct {
	Listen string `yaml:"listen,omitempty"`
}

// ServerTLS configures the TLS transport on the server.
type ServerTLS struct {
	Listen string `yaml:"listen,omitempty"`
	Cert   string `yaml:"cert,omitempty"`
	Key    string `yaml:"key,omitempty"`
	// FakeRoot optionally points at a directory of static files served to
	// browsers/probes that connect to the TLS port without the tunnel magic,
	// so the port presents a plausible web site instead of a fixed stub page.
	FakeRoot string `yaml:"fake_root,omitempty"`
}

// Shaping configures the wire-level traffic-shaping policy (padding, jitter,
// decoy traffic). See internal/framing for the semantics of each mode.
type Shaping struct {
	Padding        string `yaml:"padding,omitempty"` // none | pad | bucket | random
	PadTo          int    `yaml:"pad_to,omitempty"`
	Bucket         int    `yaml:"bucket,omitempty"`
	RandMax        int    `yaml:"rand_max,omitempty"`
	DecoyIntervalS int    `yaml:"decoy_interval_s,omitempty"`
	JitterMaxMs    int    `yaml:"jitter_max_ms,omitempty"`
	// PacingMbps caps outbound tunnel data with a token bucket (0 = off).
	// It smooths bursts on links where large UDP bursts get dropped.
	PacingMbps int `yaml:"pacing_mbps,omitempty"`
}

// File is the top-level configuration document.
type File struct {
	Client *Client `yaml:"client,omitempty"`
	Server *Server `yaml:"server,omitempty"`
}

// Save validates and writes f to path atomically, creating the file with mode
// 0600 because it usually holds a private key. It writes canonical YAML, so
// comments in a hand-edited file are not preserved.
func Save(path string, f *File) error {
	if f == nil || (f.Client == nil && f.Server == nil) {
		return errors.New("config: file must contain a client or server section")
	}
	if f.Client != nil && f.Server != nil {
		return errors.New("config: file must contain only one of client or server")
	}
	if f.Client != nil {
		if err := f.Client.Validate(); err != nil {
			return err
		}
	}
	if f.Server != nil {
		if err := f.Server.Validate(); err != nil {
			return err
		}
	}
	raw, err := yaml.Marshal(f)
	if err != nil {
		return fmt.Errorf("config: encode: %w", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(abs), ".vibe-vpn-*.yaml")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil && !errors.Is(err, os.ErrPermission) {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, abs); err != nil {
		return fmt.Errorf("config: save %s: %w", abs, err)
	}
	cleanup = false
	return nil
}

// Load reads a YAML file, unmarshals it and fills in defaults.
func Load(path string) (*File, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- path comes from the operator
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Parse unmarshals a YAML document, requires exactly one role section and
// fills in defaults. It is used by Load and by the mobile bridge, which
// receives the config as a string instead of a file.
func Parse(raw []byte) (*File, error) {
	f := &File{}
	if err := yaml.Unmarshal(raw, f); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if f.Client == nil && f.Server == nil {
		return nil, errors.New("config: file must contain a client or server section")
	}
	if f.Client != nil && f.Server != nil {
		return nil, errors.New("config: file must contain only one of client or server")
	}
	if f.Client != nil {
		f.Client.ApplyDefaults()
	}
	if f.Server != nil {
		f.Server.ApplyDefaults()
	}
	return f, nil
}

// ApplyDefaults fills in zero fields with sensible defaults.
func (c *Client) ApplyDefaults() {
	if c.MTU == 0 {
		c.MTU = DefaultMTU
	}
	if c.Keepalive == 0 {
		c.Keepalive = DefaultKeepalive
	}
	if c.SessionTimeout == 0 {
		c.SessionTimeout = DefaultSessionTimeout
	}
	if c.RekeyAfterPackets == 0 {
		c.RekeyAfterPackets = 1 << 28
	}
	if c.RekeyAfterSeconds == 0 {
		c.RekeyAfterSeconds = DefaultRekeySeconds
	}
	if c.StatsInterval == 0 {
		c.StatsInterval = DefaultStatsInterval
	}
	if c.Desync != nil {
		c.Desync.ApplyDefaults()
	}
}

// ApplyDefaults fills in zero fields with sensible defaults.
func (s *Server) ApplyDefaults() {
	if s.Listen == "" {
		s.Listen = "0.0.0.0:4433"
	}
	if s.Interface == "" {
		s.Interface = "vpn0"
	}
	if s.Subnet == "" {
		s.Subnet = DefaultSubnet
	}
	if s.OutboundInterface == "" {
		s.OutboundInterface = "eth0"
	}
	if s.MTU == 0 {
		s.MTU = DefaultMTU
	}
	if s.Subnet6 == "" {
		s.Subnet6 = DefaultSubnet6
	}
	if s.Keepalive == 0 {
		s.Keepalive = DefaultKeepalive
	}
	if s.SessionTimeout == 0 {
		s.SessionTimeout = DefaultSessionTimeout
	}
	if s.StatsInterval == 0 {
		s.StatsInterval = DefaultStatsInterval
	}
	if s.MaxSessions == 0 {
		s.MaxSessions = session.DefaultMaxSessions
	}
	if s.MaxPendingHandshakes == 0 {
		s.MaxPendingHandshakes = session.DefaultMaxPendingHandshakes
	}
}

// Validate checks the client configuration for obvious problems.
func (c *Client) Validate() error {
	if c.Server == "" {
		return errors.New("client: server address is required")
	}
	if _, _, err := net.SplitHostPort(c.Server); err != nil {
		return fmt.Errorf("client: server %q: %w", c.Server, err)
	}
	if (c.PrivateKey == "") == (c.PrivateKeyEncrypted == "") {
		return errors.New("client: exactly one of private_key or private_key_encrypted is required")
	}
	if c.ServerPublicKey == "" {
		return errors.New("client: server_public_key is required")
	}
	if c.MTU < 576 || c.MTU > 65535 {
		return fmt.Errorf("client: mtu %d out of range [576, 65535]", c.MTU)
	}
	if c.SessionTimeout > 0 && c.Keepalive >= c.SessionTimeout {
		return fmt.Errorf("client: keepalive_interval (%ds) must be smaller than session_timeout (%ds)",
			c.Keepalive, c.SessionTimeout)
	}
	if c.TLS != nil {
		if c.TLS.CA == "" && !c.TLS.Insecure {
			return errors.New("client: tls requires ca (path to the server certificate) or insecure=true")
		}
		if c.TLS.CA != "" {
			if st, err := os.Stat(c.TLS.CA); err != nil || st.IsDir() {
				return fmt.Errorf("client: tls.ca %q: %w", c.TLS.CA, err)
			}
		}
	}
	if c.RawServer != "" {
		if _, _, err := net.SplitHostPort(c.RawServer); err != nil {
			return fmt.Errorf("client: raw_server %q: %w", c.RawServer, err)
		}
	}
	if c.UDPServer != "" {
		if _, _, err := net.SplitHostPort(c.UDPServer); err != nil {
			return fmt.Errorf("client: udp_server %q: %w", c.UDPServer, err)
		}
	}
	if err := validateTransport(c.Transport, c.TLS != nil, c.RawServer != ""); err != nil {
		return err
	}
	if err := validateMetrics(c.Metrics); err != nil {
		return err
	}
	if err := c.Shaping.Validate(); err != nil {
		return err
	}
	return nil
}

// Validate checks the server configuration for obvious problems.
func (s *Server) Validate() error {
	if (s.PrivateKey == "") == (s.PrivateKeyEncrypted == "") {
		return errors.New("server: exactly one of private_key or private_key_encrypted is required")
	}
	if _, n, err := net.ParseCIDR(s.Subnet); err != nil {
		return fmt.Errorf("server: subnet %q: %w", s.Subnet, err)
	} else if n.IP.To4() == nil {
		return fmt.Errorf("server: subnet %q is not IPv4", s.Subnet)
	}
	if s.Subnet6 != "" {
		_, n6, err := net.ParseCIDR(s.Subnet6)
		if err != nil {
			return fmt.Errorf("server: subnet6 %q: %w", s.Subnet6, err)
		}
		if n6.IP.To4() != nil {
			return fmt.Errorf("server: subnet6 %q is not IPv6", s.Subnet6)
		}
	}
	if s.DNS != "" {
		if _, _, err := net.SplitHostPort(s.DNS); err != nil {
			return fmt.Errorf("server: dns %q: %w", s.DNS, err)
		}
	}
	if s.MTU < 576 || s.MTU > 65535 {
		return fmt.Errorf("server: mtu %d out of range [576, 65535]", s.MTU)
	}
	if s.SessionTimeout > 0 && s.Keepalive >= s.SessionTimeout {
		return fmt.Errorf("server: keepalive_interval (%ds) must be smaller than session_timeout (%ds)",
			s.Keepalive, s.SessionTimeout)
	}
	if s.MaxSessions < 0 {
		return fmt.Errorf("server: max_sessions %d must be non-negative", s.MaxSessions)
	}
	if s.MaxPendingHandshakes < 0 {
		return fmt.Errorf("server: max_pending_handshakes %d must be non-negative", s.MaxPendingHandshakes)
	}
	if s.TLS != nil {
		if s.TLS.Listen == "" || s.TLS.Cert == "" || s.TLS.Key == "" {
			return errors.New("server: tls requires listen, cert and key")
		}
		if st, err := os.Stat(s.TLS.Cert); err != nil || st.IsDir() {
			return fmt.Errorf("server: tls.cert %q: %w", s.TLS.Cert, err)
		}
		if st, err := os.Stat(s.TLS.Key); err != nil || st.IsDir() {
			return fmt.Errorf("server: tls.key %q: %w", s.TLS.Key, err)
		}
		if s.TLS.FakeRoot != "" {
			if st, err := os.Stat(s.TLS.FakeRoot); err != nil || !st.IsDir() {
				return fmt.Errorf("server: tls.fake_root %q: %w", s.TLS.FakeRoot, err)
			}
		}
	}
	if s.Raw != nil {
		if s.Raw.Listen == "" {
			return errors.New("server: raw requires listen")
		}
	}
	if err := validateTransport(s.Transport, s.TLS != nil, s.Raw != nil); err != nil {
		return err
	}
	if err := validateMetrics(s.Metrics); err != nil {
		return err
	}
	if err := s.Shaping.Validate(); err != nil {
		return err
	}
	return nil
}

// validateMetrics requires the metrics endpoint to be on a loopback address so
// it is never exposed unintentionally.
func validateMetrics(addr string) error {
	if addr == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("metrics: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("metrics: address must be a loopback IP (e.g. 127.0.0.1:9090), got %q", addr)
	}
	return nil
}

// validateTransport checks the transport selector. An empty value enables
// every configured carrier (the generated multi-transport setup); an explicit
// value selects exactly that carrier, so tls requires a tls section and raw
// requires a raw endpoint on the same side.
func validateTransport(sel string, tlsPresent, rawPresent bool) error {
	switch sel {
	case "", "udp", "tls", "raw":
	default:
		return fmt.Errorf("transport: unknown %q (use udp|tls|raw)", sel)
	}
	if sel == "tls" && !tlsPresent {
		return errors.New("transport: tls requires a tls section")
	}
	if sel == "raw" && !rawPresent {
		return errors.New("transport: raw requires a raw_server/raw listen endpoint")
	}
	return nil
}

// Validate checks the shaping policy.
func (s *Shaping) Validate() error {
	switch s.Padding {
	case "", "none", "pad", "bucket", "random", "web":
	default:
		return fmt.Errorf("shaping: unknown padding %q (use none|pad|bucket|random|web)", s.Padding)
	}
	if s.Padding == "pad" && s.PadTo <= 0 {
		return errors.New("shaping: pad mode requires pad_to > 0")
	}
	if s.Padding == "bucket" && s.Bucket <= 0 {
		return errors.New("shaping: bucket mode requires bucket > 0")
	}
	if s.PacingMbps < 0 {
		return fmt.Errorf("shaping: pacing_mbps must not be negative")
	}
	if s.Padding == "random" && s.RandMax < 0 {
		return errors.New("shaping: rand_max must be >= 0")
	}
	return nil
}
