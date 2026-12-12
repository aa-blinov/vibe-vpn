package main

import (
	"reflect"
	"testing"

	"github.com/aa-blinov/vibe-vpn/internal/config"
)

func planEq(t *testing.T, cc *config.Client, want []string) {
	t.Helper()
	if got := transportPlan(cc); !reflect.DeepEqual(got, want) {
		t.Fatalf("transportPlan(%+v) = %v, want %v", cc, got, want)
	}
}

// TestTransportPlanExplicitSelectorIsExact pins the selector semantics: an
// explicit transport picks exactly that carrier even when other sections are
// present; an empty selector keeps the legacy TLS -> raw -> UDP chain.
func TestTransportPlanExplicitSelectorIsExact(t *testing.T) {
	full := &config.Client{
		Server:    "203.0.113.1:443",
		UDPServer: "203.0.113.1:4433",
		RawServer: "203.0.113.1:4444",
		TLS:       &config.ClientTLS{Insecure: true},
		Transport: "udp",
	}
	planEq(t, full, []string{"udp"})

	full.Transport = "tls"
	planEq(t, full, []string{"tls"})

	full.Transport = "raw"
	planEq(t, full, []string{"raw"})

	full.Transport = ""
	planEq(t, full, []string{"tls", "raw", "udp"})
}

func TestTransportPlanEmptySelectorNoTLS(t *testing.T) {
	cc := &config.Client{Server: "203.0.113.1:4433"}
	planEq(t, cc, []string{"udp"})
}

func TestUDPAddrPrefersUDPServer(t *testing.T) {
	cc := &config.Client{Server: "h:443", UDPServer: "h:4433"}
	if got := udpAddr(cc); got != "h:4433" {
		t.Fatalf("udpAddr = %q, want h:4433", got)
	}
	cc.UDPServer = ""
	if got := udpAddr(cc); got != "h:443" {
		t.Fatalf("udpAddr fallback = %q, want h:443", got)
	}
}

func TestServedTransportsExplicitSelectorIsExact(t *testing.T) {
	sc := &config.Server{
		Listen: "0.0.0.0:4433",
		TLS:    &config.ServerTLS{Listen: "0.0.0.0:443", Cert: "c", Key: "k"},
		Raw:    &config.ServerRaw{Listen: "0.0.0.0:4444"},
	}
	got := servedTransports(sc)
	if !got["udp"] || !got["tls"] || !got["raw"] {
		t.Fatalf("empty selector should serve all configured listeners, got %v", got)
	}
	sc.Transport = "tls"
	got = servedTransports(sc)
	if got["udp"] || !got["tls"] || got["raw"] {
		t.Fatalf("transport=tls should serve only TLS, got %v", got)
	}
	sc.Transport = "udp"
	got = servedTransports(sc)
	if !got["udp"] || got["tls"] || got["raw"] {
		t.Fatalf("transport=udp should serve only UDP, got %v", got)
	}
}
