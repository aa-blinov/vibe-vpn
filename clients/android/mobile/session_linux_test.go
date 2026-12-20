//go:build linux

package mobile

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"log"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/aa-blinov/vibe-vpn/internal/crypto"
	"github.com/aa-blinov/vibe-vpn/internal/session"
	"github.com/aa-blinov/vibe-vpn/internal/transport"
	"github.com/aa-blinov/vibe-vpn/internal/transport/udp"
)

// fakeServerTUN stands in for the server's TUN device; in receives packets
// the server should deliver to the internet, out collects packets the server
// sends towards the client.
type fakeServerTUN struct {
	in  chan []byte
	out chan []byte
}

func newFakeServerTUN() *fakeServerTUN {
	return &fakeServerTUN{in: make(chan []byte, 64), out: make(chan []byte, 64)}
}

func (f *fakeServerTUN) ReadPacket() ([]byte, error) { return <-f.in, nil }
func (f *fakeServerTUN) WritePacket(b []byte) error {
	f.out <- append([]byte(nil), b...)
	return nil
}

type discardLog struct{}

func (discardLog) Write(p []byte) (int, error) { return len(p), nil }

// TestMobileSessionRoundTrip exercises the exact path the Android VpnService
// uses: an already-open TUN fd (here one end of a SOCK_SEQPACKET socketpair)
// is handed to Start, the client handshakes with a real UDP server, IPv4
// packets flow both ways, and Stop tears the session down.
func TestMobileSessionRoundTrip(t *testing.T) {
	serverKP, err := crypto.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, subnet, err := net.ParseCIDR("10.77.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := session.NewManager(session.ServerConfig{
		Keypair:          serverKP,
		Subnet:           subnet,
		MTU:              1280,
		Keepalive:        time.Second,
		SessionTimeout:   5 * time.Second,
		HandshakeTimeout: 2 * time.Second,
		Log:              log.New(discardLog{}, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	srvTUN := newFakeServerTUN()
	mgr.SetTUN(srvTUN)
	ctx, cancel := context.WithCancel(context.Background())
	go mgr.TunLoop(ctx)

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
	t.Cleanup(func() {
		cancel()
		_ = us.Close()
		mgr.CloseAll()
	})

	clientKP, err := crypto.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	yaml := `client:
  server: ` + us.Addr().String() + `
  transport: udp
  private_key: ` + crypto.EncodeKey(clientKP.Private) + `
  server_public_key: ` + crypto.EncodeKey(serverKP.Public) + `
  client_ip: 10.77.0.7
  mtu: 1280
  keepalive_interval: 1
  session_timeout: 5
  setup_routing: false
  setup_dns: false
  shaping:
    padding: none
`
	if _, err := DescribeConfig(yaml); err != nil {
		t.Fatalf("DescribeConfig: %v", err)
	}

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatal(err)
	}
	// fds[0] goes to the bridge (the Android TUN fd); fds[1] plays the kernel
	// side: packets written to it are read by the session, and packets the
	// session writes to TUN arrive on it.
	defer unix.Close(fds[1])
	sess, err := Start(yaml, "", fds[0], "tun0")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			sess.Stop()
		}
	})

	waitStatus := func(cond func(map[string]any) bool) map[string]any {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		var last map[string]any
		for time.Now().Before(deadline) {
			var st map[string]any
			if err := json.Unmarshal([]byte(sess.Status()), &st); err != nil {
				t.Fatalf("status JSON: %v", err)
			}
			last = st
			if cond(st) {
				return st
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for status; last=%v logs=%s", last, sess.Logs())
		return nil
	}
	st := waitStatus(func(st map[string]any) bool {
		ok, _ := st["connected"].(bool)
		return ok
	})
	if st["ip"] != "10.77.0.7" || st["gateway"] != "10.77.0.1" {
		t.Fatalf("assignment = ip %v gw %v, want 10.77.0.7/10.77.0.1", st["ip"], st["gateway"])
	}
	if mismatch, _ := st["ip_mismatch"].(bool); mismatch {
		t.Fatal("configured client_ip and assigned IP should match")
	}
	if hs, _ := st["handshakes"].(float64); hs != 1 {
		t.Fatalf("handshakes = %v, want 1", st["handshakes"])
	}

	// Client -> server: write an IPv4 packet as the kernel would deliver it
	// to the VpnService TUN.
	clientIP := net.ParseIP("10.77.0.7")
	dst := net.ParseIP("8.8.8.8")
	pkt := testIPv4(clientIP, dst, []byte("ping"))
	if _, err := unix.Write(fds[1], pkt); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-srvTUN.out:
		if len(got) < 20 || !net.IP(got[12:16]).Equal(clientIP) || !net.IP(got[16:20]).Equal(dst) {
			t.Fatalf("server TUN got %x, want %s -> %s", got, clientIP, dst)
		}
		if string(got[20:]) != "ping" {
			t.Fatalf("server TUN payload = %q, want ping", got[20:])
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("server never received the packet; logs=%s", sess.Logs())
	}

	// Server -> client: inject the reply and read it from the kernel side of
	// the TUN fd.
	srvTUN.in <- testIPv4(dst, clientIP, []byte("pong"))
	replyCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 2048)
		n, err := unix.Read(fds[1], buf)
		if err == nil {
			replyCh <- append([]byte(nil), buf[:n]...)
		} else {
			replyCh <- nil
		}
	}()
	select {
	case got := <-replyCh:
		if len(got) < 20 || string(got[20:]) != "pong" || !net.IP(got[12:16]).Equal(dst) {
			t.Fatalf("TUN reply = %x, want pong from %s", got, dst)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("client TUN never received the reply; logs=%s", sess.Logs())
	}

	waitStatus(func(st map[string]any) bool {
		rx, _ := st["rx_packets"].(float64)
		return rx >= 1
	})
	stopped = true
	done := make(chan struct{})
	go func() {
		sess.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return")
	}
	var after map[string]any
	if err := json.Unmarshal([]byte(sess.Status()), &after); err != nil {
		t.Fatal(err)
	}
	if running, _ := after["running"].(bool); running {
		t.Fatal("session still marked running after Stop")
	}
}

func testIPv4(src, dst net.IP, payload []byte) []byte {
	pkt := make([]byte, 20+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	copy(pkt[12:16], src.To4())
	copy(pkt[16:20], dst.To4())
	copy(pkt[20:], payload)
	return pkt
}
