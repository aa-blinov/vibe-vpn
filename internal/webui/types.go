// Package webui serves the local vibe-vpn management dashboard: a loopback
// HTTP server with an embedded single-page UI, a token-protected JSON API,
// live status polling, connect/disconnect actions and a configuration editor.
package webui

import (
	"context"
	"time"

	"github.com/aa-blinov/vibe-vpn/internal/history"
)

// Controller is the bridge between the HTTP handlers and the running
// vibe-vpn installation. cmd/vpn implements it with config/ctl/quick; tests
// provide a fake.
type Controller interface {
	Role() string
	ConfigPath() string
	Status(ctx context.Context) StatusResult
	Logs(ctx context.Context, lines int) LogsResult
	History(ctx context.Context, minutes int) HistoryResult
	Sessions(ctx context.Context) SessionsResult
	Config(ctx context.Context) (any, error)
	SaveConfig(ctx context.Context, body []byte) (any, error)
	Connect(ctx context.Context) error
	Disconnect(ctx context.Context) error
}

// Metrics is the normalized subset of the ctl status line the dashboard
// charts and cards consume. Missing fields stay zero.
type Metrics struct {
	TxBytes     float64 `json:"tx_bytes"`
	RxBytes     float64 `json:"rx_bytes"`
	TxPackets   float64 `json:"tx_packets"`
	RxPackets   float64 `json:"rx_packets"`
	RTTMs       float64 `json:"rtt_ms"`
	LossPercent float64 `json:"loss_percent"`
	Dropped     float64 `json:"dropped"`
	Handshakes  float64 `json:"handshakes"`
	Reconnects  float64 `json:"reconnects"`
	Rekeys      float64 `json:"rekeys"`
	Migrations  float64 `json:"migrations"`
	BatchesTx   float64 `json:"batches_tx"`
	BatchesRx   float64 `json:"batches_rx"`
	PTB         float64 `json:"ptb"`
	Sessions    float64 `json:"sessions"`
	Pending     float64 `json:"pending"`
}

// Overview is the answer to GET /api/status.
type Overview struct {
	Role       string       `json:"role"`
	ConfigPath string       `json:"config_path"`
	Status     StatusResult `json:"status"`
}

// StatusResult is the normalized status payload inside Overview.
type StatusResult struct {
	Connected bool              `json:"connected"`
	Service   string            `json:"service,omitempty"`
	Error     string            `json:"error,omitempty"`
	Raw       string            `json:"raw,omitempty"`
	Fields    map[string]string `json:"fields,omitempty"`
	Metrics   Metrics           `json:"metrics"`
	UpdatedAt time.Time         `json:"updated_at"`
}

// LogsResult is the answer to GET /api/logs.
type LogsResult struct {
	Path      string   `json:"path"`
	Available bool     `json:"available"`
	Lines     []string `json:"lines"`
}

// ClientSession is one authenticated client connected to a server profile.
type ClientSession struct {
	SID            uint32 `json:"sid"`
	IP             string `json:"ip,omitempty"`
	IP6            string `json:"ip6,omitempty"`
	ClientKey      string `json:"client_key,omitempty"`
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
	RemoteAddr     string `json:"remote_addr,omitempty"`
	ConnectedAt    int64  `json:"connected_at"`
	LastSeen       int64  `json:"last_seen"`
	TxPackets      uint64 `json:"tx_packets"`
	TxBytes        uint64 `json:"tx_bytes"`
	RxPackets      uint64 `json:"rx_packets"`
	RxBytes        uint64 `json:"rx_bytes"`
	Dropped        uint64 `json:"dropped"`
	Rekeys         uint64 `json:"rekeys"`
	Migrations     uint64 `json:"migrations"`
	BatchesTx      uint64 `json:"batches_tx"`
	BatchesRx      uint64 `json:"batches_rx"`
}

// SessionsResult is the answer to GET /api/sessions on server profiles.
type SessionsResult struct {
	Available bool            `json:"available"`
	Sessions  []ClientSession `json:"sessions"`
	Error     string          `json:"error,omitempty"`
}

// HistoryResult is the answer to GET /api/history.
type HistoryResult struct {
	Path            string           `json:"path"`
	Available       bool             `json:"available"`
	RangeMinutes    int              `json:"range_minutes"`
	IntervalSeconds int              `json:"interval_seconds"`
	Samples         []history.Sample `json:"samples"`
	Error           string           `json:"error,omitempty"`
}

// ShapingView is the editable wire-shaping section shared by both roles.
type ShapingView struct {
	Padding        string `json:"padding"`
	PadTo          int    `json:"pad_to"`
	Bucket         int    `json:"bucket"`
	RandMax        int    `json:"rand_max"`
	DecoyIntervalS int    `json:"decoy_interval_s"`
	JitterMaxMs    int    `json:"jitter_max_ms"`
	PacingMbps     int    `json:"pacing_mbps"`
}

// ClientTLSView is the editable client TLS section.
type ClientTLSView struct {
	ServerName  string `json:"server_name"`
	CA          string `json:"ca"`
	Insecure    bool   `json:"insecure"`
	Fingerprint string `json:"fingerprint"`
}

// DesyncView is the editable client DPI desync section.
type DesyncView struct {
	Enabled   bool   `json:"enabled"`
	NFQWS     string `json:"nfqws"`
	Queue     int    `json:"queue"`
	DPIDesync string `json:"dpi_desync"`
	SplitPos  string `json:"split_pos"`
	Fooling   string `json:"fooling"`
	Strategy  string `json:"strategy"`
	LuaDir    string `json:"lua_dir"`
}

// ClientConfigView is the editable client configuration. Secret key material
// is never sent to the browser; the *_set flags only report its presence.
type ClientConfigView struct {
	Server              string         `json:"server"`
	Transport           string         `json:"transport"`
	UDPServer           string         `json:"udp_server"`
	RawServer           string         `json:"raw_server"`
	MTU                 int            `json:"mtu"`
	Keepalive           int            `json:"keepalive_interval"`
	SessionTimeout      int            `json:"session_timeout"`
	RekeyAfterPackets   uint64         `json:"rekey_after_packets"`
	RekeyAfterSeconds   int            `json:"rekey_after_seconds"`
	SetupRouting        bool           `json:"setup_routing"`
	SetupDNS            bool           `json:"setup_dns"`
	KillSwitch          bool           `json:"kill_switch"`
	Metrics             string         `json:"metrics"`
	Ctl                 string         `json:"ctl"`
	StatsInterval       int            `json:"stats_interval"`
	ServerPublicKey     string         `json:"server_public_key"`
	PrivateKeySet       bool           `json:"private_key_set"`
	PrivateKeyEncrypted bool           `json:"private_key_encrypted"`
	TLS                 *ClientTLSView `json:"tls,omitempty"`
	Desync              *DesyncView    `json:"desync,omitempty"`
	Shaping             ShapingView    `json:"shaping"`
}

// ServerTLSView is the editable server TLS section.
type ServerTLSView struct {
	Listen   string `json:"listen"`
	Cert     string `json:"cert"`
	Key      string `json:"key"`
	FakeRoot string `json:"fake_root"`
}

// ServerRawView is the editable server raw TCP section.
type ServerRawView struct {
	Listen string `json:"listen"`
}

// ServerConfigView is the editable server configuration. As on the client,
// private key material stays in the file and is only reported as present.
type ServerConfigView struct {
	Listen               string         `json:"listen"`
	Transport            string         `json:"transport"`
	Interface            string         `json:"interface"`
	Subnet               string         `json:"subnet"`
	Subnet6              string         `json:"subnet6"`
	DNS                  string         `json:"dns"`
	OutboundInterface    string         `json:"outbound_interface"`
	NAT                  bool           `json:"nat"`
	MTU                  int            `json:"mtu"`
	Keepalive            int            `json:"keepalive_interval"`
	SessionTimeout       int            `json:"session_timeout"`
	MaxSessions          int            `json:"max_sessions"`
	MaxPendingHandshakes int            `json:"max_pending_handshakes"`
	StatsInterval        int            `json:"stats_interval"`
	Metrics              string         `json:"metrics"`
	Ctl                  string         `json:"ctl"`
	Peers                []string       `json:"peers"`
	PrivateKeySet        bool           `json:"private_key_set"`
	PrivateKeyEncrypted  bool           `json:"private_key_encrypted"`
	TLS                  *ServerTLSView `json:"tls,omitempty"`
	Raw                  *ServerRawView `json:"raw,omitempty"`
	Shaping              ShapingView    `json:"shaping"`
}
