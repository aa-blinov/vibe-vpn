package mobile

import (
	"strings"
	"testing"
)

func TestDescribeConfigRequiresClientIP(t *testing.T) {
	base := `client:
  server: 203.0.113.1:4433
  transport: udp
  private_key: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  server_public_key: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
  mtu: 1280
`
	if _, err := DescribeConfig(base); err == nil || !strings.Contains(err.Error(), "client_ip") {
		t.Fatalf("missing client_ip: err = %v, want client_ip error", err)
	}
	withIP := base + "  client_ip: 10.77.0.2\n"
	out, err := DescribeConfig(withIP)
	if err != nil {
		t.Fatalf("DescribeConfig: %v", err)
	}
	for _, want := range []string{`"client_ip":"10.77.0.2"`, `"mtu":1280`, `"transports":["udp"]`} {
		if !strings.Contains(out, want) {
			t.Fatalf("DescribeConfig = %s, want %s", out, want)
		}
	}
}
