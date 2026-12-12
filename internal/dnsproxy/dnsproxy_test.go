package dnsproxy

import (
	"net"
	"testing"
	"time"
)

// TestForwardRelaysVerbatim stands up a fake upstream resolver and checks
// that a query datagram is relayed byte-for-byte and the reply comes back.
func TestForwardRelaysVerbatim(t *testing.T) {
	// Fake upstream: echoes with a prefix so we can tell it responded.
	upConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer upConn.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, src, err := upConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			reply := append([]byte("ANS:"), buf[:n]...)
			_, _ = upConn.WriteToUDP(reply, src)
		}
	}()

	srv, err := Listen("127.0.0.1:0", upConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	c, err := net.Dial("udp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	query := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 'q'}
	if _, err := c.Write(query); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	want := append([]byte("ANS:"), query...)
	if string(buf[:n]) != string(want) {
		t.Fatalf("reply = %q, want %q", buf[:n], want)
	}
}

func TestListenRequiresUpstream(t *testing.T) {
	if _, err := Listen("127.0.0.1:0", ""); err == nil {
		t.Fatal("empty upstream should fail")
	}
}
