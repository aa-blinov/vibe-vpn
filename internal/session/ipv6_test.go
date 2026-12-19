package session

import (
	"context"
	"encoding/binary"
	"log"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/aa-blinov/vibe-vpn/internal/crypto"
	"github.com/aa-blinov/vibe-vpn/internal/transport"
	"github.com/aa-blinov/vibe-vpn/internal/transport/udp"
)

func ipv6Packet(src, dst net.IP, payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6] = 59 // no next header
	copy(pkt[8:24], src.To16())
	copy(pkt[24:40], dst.To16())
	copy(pkt[40:], payload)
	return pkt
}

func startServer6(t testing.TB, kp *crypto.Keypair) *testServer {
	t.Helper()
	_, sub6, err := net.ParseCIDR("fd00:77::/64")
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager(ServerConfig{
		Keypair:          kp,
		Subnet:           testSubnet(t),
		Subnet6:          sub6,
		MTU:              1280,
		Keepalive:        time.Second,
		SessionTimeout:   5 * time.Second,
		HandshakeTimeout: 2 * time.Second,
		Log:              log.New(discard{}, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	tun := newFakeTUN()
	mgr.SetTUN(tun)
	us, err := udp.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	us.SetOnFirstDatagram(func(remote netip.AddrPort, data []byte, reply func([]byte) error) bool {
		return mgr.AdmitFirstDatagram(net.ParseIP(remote.Addr().String()), data, reply)
	})
	us.SetOnNewPeer(func(_ netip.AddrPort, tr transport.Transport) bool {
		return mgr.HandleTransport(tr)
	})
	ctx, cancel := context.WithCancel(context.Background())
	go mgr.TunLoop(ctx)
	t.Cleanup(func() {
		cancel()
		us.Close()
	})
	return &testServer{mgr: mgr, addr: us.Addr().String(), tun: tun, udpSrv: us, cancel: cancel}
}

// TestIPv6DataFlow verifies dual-stack forwarding: the client receives an
// IPv6 address alongside IPv4, IPv6 packets flow both ways, and a spoofed
// IPv6 source is dropped by the server.
func TestIPv6DataFlow(t *testing.T) {
	serverKP := testKeypair(t)
	srv := startServer6(t, serverKP)
	client, ctun, assigned := newTestClient(t, srv, testKeypair(t), serverKP.Public, ClientConfig{})
	waitAssigned(t, assigned)
	waitFor(t, "IPv6 assignment", func() bool { return client.IP6() != nil })
	clientIP6 := client.IP6()
	if gw6 := client.Gateway6(); gw6 == nil || !gw6.Equal(net.ParseIP("fd00:77::1")) {
		t.Fatalf("unexpected IPv6 gateway %v", gw6)
	}
	target6 := net.ParseIP("fd00:99::1")

	// Client -> server through the tunnel.
	ctun.in <- ipv6Packet(clientIP6, target6, []byte("ping6"))
	pkt := srv.readTUNPacket(t)
	if !net.IP(pkt[8:24]).Equal(clientIP6) || !net.IP(pkt[24:40]).Equal(target6) {
		t.Fatalf("server IPv6 packet has unexpected addresses src=%v dst=%v", pkt[8:16], pkt[24:32])
	}

	// Server -> client.
	srv.tun.in <- ipv6Packet(target6, clientIP6, []byte("pong6"))
	select {
	case reply := <-ctun.out:
		if !net.IP(reply[24:40]).Equal(clientIP6) {
			t.Fatal("client IPv6 reply has unexpected destination")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client never received IPv6 reply")
	}

	// Spoofed source is dropped at the server.
	spoof := net.ParseIP("fd00:77::dead")
	ctun.in <- ipv6Packet(spoof, target6, []byte("spoof"))
	time.Sleep(400 * time.Millisecond)
	if len(srv.tun.out) != 0 {
		t.Fatal("spoofed IPv6 packet reached the server TUN")
	}
}

// TestCookieChallengePadded verifies the rate-limit challenge is padded to
// handshake-message-2 length (48 bytes) with a valid cookie in front.
func TestCookieChallengePadded(t *testing.T) {
	kp := testKeypair(t)
	mgr, err := NewManager(ServerConfig{Keypair: kp, Subnet: testSubnet(t)})
	if err != nil {
		t.Fatal(err)
	}
	ip := []byte("203.0.113.7")
	ch := mgr.cookieChallenge(ip)
	if len(ch) != 48 {
		t.Fatalf("challenge length = %d, want 48", len(ch))
	}
	if !mgr.validCookie(ip, ch[:32]) {
		t.Fatal("cookie prefix of the challenge must verify")
	}
}

// TestPoolCapacityClamp verifies MaxSessions is clamped to the subnet size.
func TestPoolCapacityClamp(t *testing.T) {
	kp := testKeypair(t)
	mgr, err := NewManager(ServerConfig{Keypair: kp, Subnet: testSubnet(t), MaxSessions: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if mgr.cfg.MaxSessions != 253 {
		t.Fatalf("MaxSessions = %d, want clamped to 253 for a /24", mgr.cfg.MaxSessions)
	}
}
