package session

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aa-blinov/vibe-vpn/internal/crypto"
	"github.com/aa-blinov/vibe-vpn/internal/protocol"
	"github.com/aa-blinov/vibe-vpn/internal/transport"
	"github.com/aa-blinov/vibe-vpn/internal/transport/rawtcp"
	"github.com/aa-blinov/vibe-vpn/internal/transport/tlsx"
	"github.com/aa-blinov/vibe-vpn/internal/transport/udp"
)

func discardLogger() *log.Logger { return log.New(discard{}, "", 0) }

// ---------------------------------------------------------------- batches

func TestBatchEncodeDecode(t *testing.T) {
	pkts := [][]byte{[]byte("first"), []byte("second packet"), []byte("x")}
	payload, err := encodeBatch(pkts)
	if err != nil {
		t.Fatal(err)
	}
	var got [][]byte
	if err := walkBatch(payload, func(p []byte) error {
		got = append(got, append([]byte(nil), p...))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(pkts) {
		t.Fatalf("decoded %d packets, want %d", len(got), len(pkts))
	}
	for i := range pkts {
		if !bytes.Equal(got[i], pkts[i]) {
			t.Fatalf("packet %d = %q, want %q", i, got[i], pkts[i])
		}
	}

	bad := [][]byte{
		{},
		{0, 0},                       // zero-length entry
		{0, 5, 'a'},                  // truncated entry
		{0, 1, 'a', 7},               // trailing garbage
		append([]byte{0, 1, 'a'}, 0), // dangling length byte
	}
	for _, b := range bad {
		if err := walkBatch(b, func([]byte) error { return nil }); err == nil {
			t.Errorf("malformed batch %v accepted", b)
		}
	}
	// Too many tiny entries.
	tooMany := make([]byte, 0, (maxBatchEntries+2)*3)
	for i := 0; i < maxBatchEntries+1; i++ {
		tooMany = append(tooMany, 0, 1, 'z')
	}
	if err := walkBatch(tooMany, func([]byte) error { return nil }); err == nil {
		t.Error("oversized batch entry count accepted")
	}
}

func TestCapabilitiesAndBatchingRoundtrip(t *testing.T) {
	serverKP := testKeypair(t)
	srv := startServer(t, serverKP, testSubnet(t), 1280, nil)
	client, ctun, assigned := newTestClient(t, srv, testKeypair(t), serverKP.Public, ClientConfig{})
	clientIP := waitAssigned(t, assigned)
	waitFor(t, "server pending count to clear after auth", func() bool {
		return srv.mgr.Pending() == 0
	})

	waitFor(t, "client to learn batching capability", func() bool {
		return byte(client.peerCaps.Load())&protocol.CapBatching != 0
	})
	waitFor(t, "server to learn batching capability", func() bool {
		srv.mgr.mu.Lock()
		defer srv.mgr.mu.Unlock()
		for _, s := range srv.mgr.byID {
			if byte(s.peerCaps.Load())&protocol.CapBatching != 0 {
				return true
			}
		}
		return false
	})

	const n = 80
	for i := 0; i < n; i++ {
		ctun.in <- ipv4(clientIP, net.ParseIP("8.8.8.8"), []byte{byte(i)})
	}
	seen := make(map[byte]bool)
	readDeadline := time.After(5 * time.Second)
readLoop:
	for len(seen) < n {
		select {
		case pkt := <-srv.tun.out:
			if len(pkt) != 21 {
				t.Fatalf("unexpected packet length %d", len(pkt))
			}
			seen[pkt[20]] = true
		case <-readDeadline:
			srv.mgr.mu.Lock()
			for _, s := range srv.mgr.byID {
				t.Logf("server session stats: %s caps=%d", s.stats.Dump("server"), s.peerCaps.Load())
			}
			srv.mgr.mu.Unlock()
			t.Logf("client stats: %s peerCaps=%d", client.Stats().Dump("client"), client.peerCaps.Load())
			t.Logf("srv.tun.out len=%d seen=%d", len(srv.tun.out), len(seen))
			t.Fatalf("received %d/%d packets", len(seen), n)
			break readLoop
		}
	}
	waitFor(t, "client to batch packets", func() bool {
		return client.Stats().BatchesSent.Load() > 0
	})
	waitFor(t, "server to receive batches", func() bool {
		srv.mgr.mu.Lock()
		defer srv.mgr.mu.Unlock()
		for _, s := range srv.mgr.byID {
			if s.stats.BatchesReceived.Load() > 0 {
				return true
			}
		}
		return false
	})

	// Server -> client direction batches replies.
	for i := 0; i < n; i++ {
		srv.tun.in <- ipv4(net.ParseIP("8.8.8.8"), clientIP, []byte{byte(i)})
	}
	got := 0
	deadline := time.After(8 * time.Second)
	for got < n {
		select {
		case pkt := <-ctun.out:
			if len(pkt) == 21 {
				got++
			}
		case <-deadline:
			t.Fatalf("received %d/%d replies from server", got, n)
		}
	}
	waitFor(t, "client to receive batches", func() bool {
		return client.Stats().BatchesReceived.Load() > 0
	})
	waitFor(t, "server to send batches", func() bool {
		srv.mgr.mu.Lock()
		defer srv.mgr.mu.Unlock()
		for _, s := range srv.mgr.byID {
			if s.stats.BatchesSent.Load() > 0 {
				return true
			}
		}
		return false
	})
}

// ---------------------------------------------------------------- pacing

func TestPacerTokenBucket(t *testing.T) {
	now := time.Unix(1000, 0)
	var slept time.Duration
	p := &pacer{
		rate: 1000, burst: 1500, tokens: 1500, last: now,
		now:   func() time.Time { return now },
		sleep: func(d time.Duration) { slept += d; now = now.Add(d) },
	}
	// Fits in the initial bucket: no wait, 500 tokens left.
	p.wait(1000)
	if slept != 0 {
		t.Fatalf("unexpected wait %v for packet within bucket", slept)
	}
	// Needs 500 more tokens: 0.5s at 1000 B/s.
	p.wait(1000)
	if slept != 500*time.Millisecond {
		t.Fatalf("waited %v, want 500ms", slept)
	}
	// After a full second idle the bucket refills; no wait.
	now = now.Add(time.Second)
	p.wait(500)
	if slept != 500*time.Millisecond {
		t.Fatalf("unexpected wait after refill: total %v", slept)
	}
	// Disabled pacer never sleeps.
	var nilP *pacer
	nilP.wait(1 << 20)
	if newPacer(0) != nil || newPacer(-1) != nil {
		t.Fatal("non-positive pacing must yield nil pacer")
	}
	if newPacer(8_000_000) == nil {
		t.Fatal("positive pacing rate must yield a pacer")
	}
}

// ---------------------------------------------------------------- PTB

func TestClientSynthesizesPTBForOversizedPacket(t *testing.T) {
	serverKP := testKeypair(t)
	srv := startServer(t, serverKP, testSubnet(t), 1280, nil)
	client, ctun, assigned := newTestClient(t, srv, testKeypair(t), serverKP.Public, ClientConfig{})
	clientIP := waitAssigned(t, assigned)

	oversized := ipv4(clientIP, net.ParseIP("8.8.8.8"), make([]byte, 1320))
	ctun.in <- oversized

	select {
	case reply := <-ctun.out:
		if len(reply) < 20+8 || reply[0]>>4 != 4 || reply[9] != 1 {
			t.Fatalf("not an IPv4 ICMP reply: % x", reply[:min(len(reply), 24)])
		}
		if !net.IP(reply[12:16]).Equal(srv.mgr.Gateway()) || !net.IP(reply[16:20]).Equal(clientIP) {
			t.Fatalf("wrong PTB addresses: %v -> %v", net.IP(reply[12:16]), net.IP(reply[16:20]))
		}
		icmp := reply[20:]
		if icmp[0] != 3 || icmp[1] != 4 {
			t.Fatalf("ICMP type/code %d/%d, want 3/4", icmp[0], icmp[1])
		}
		if got := uint16(icmp[6])<<8 | uint16(icmp[7]); got != 1280 {
			t.Fatalf("reported MTU %d, want 1280", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no ICMP Fragmentation Needed synthesized")
	}
	waitFor(t, "PTB counter", func() bool { return client.Stats().PTBSent.Load() == 1 })
	select {
	case pkt := <-srv.tun.out:
		t.Fatalf("oversized packet reached the server: %d bytes", len(pkt))
	case <-time.After(100 * time.Millisecond):
	}
}

func TestServerSendsPTBForOversizedData(t *testing.T) {
	serverKP := testKeypair(t)
	srv := startServer(t, serverKP, testSubnet(t), 1280, nil)
	clientIP := net.ParseIP("10.77.0.2")
	s := &serverSession{
		mgr:     srv.mgr,
		keys:    &Keys{},
		ip:      clientIP,
		replyCh: make(chan []byte, 4),
	}
	oversized := ipv4(clientIP, net.ParseIP("8.8.8.8"), make([]byte, 1320))
	if err := s.handleData(oversized); err != nil {
		t.Fatal(err)
	}
	select {
	case reply := <-s.replyCh:
		if len(reply) < 28 || reply[9] != 1 {
			t.Fatalf("not an ICMP reply: % x", reply[:min(len(reply), 24)])
		}
		icmp := reply[20:]
		if icmp[0] != 3 || icmp[1] != 4 {
			t.Fatalf("ICMP type/code %d/%d, want 3/4", icmp[0], icmp[1])
		}
		if got := uint16(icmp[6])<<8 | uint16(icmp[7]); got != 1280 {
			t.Fatalf("reported MTU %d, want 1280", got)
		}
	default:
		t.Fatal("server did not synthesize an ICMP PTB reply")
	}
	if s.stats.PTBSent.Load() != 1 {
		t.Fatalf("PTBSent = %d, want 1", s.stats.PTBSent.Load())
	}
}

// ---------------------------------------------------------------- pending DoS

func TestPendingHandshakesBoundedAndSeparateFromSessions(t *testing.T) {
	kp := testKeypair(t)
	mgr, err := NewManager(ServerConfig{
		Keypair:              kp,
		Subnet:               testSubnet(t),
		MaxSessions:          1,
		MaxPendingHandshakes: 2,
		HandshakeTimeout:     150 * time.Millisecond,
		Log:                  discardLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetTUN(newFakeTUN())
	mk := func() *memTransport {
		return &memTransport{recv: make(chan []byte, 4), done: make(chan struct{})}
	}
	t1, t2, t3 := mk(), mk(), mk()
	defer t1.Close()
	defer t2.Close()
	defer t3.Close()
	if !mgr.HandleTransport(t1) || !mgr.HandleTransport(t2) {
		t.Fatal("first two pending handshakes should be admitted")
	}
	if mgr.HandleTransport(t3) {
		t.Fatal("pending cap must reject a third unauthenticated transport")
	}
	if mgr.Active() != 0 || mgr.Stats().Sessions.Load() != 0 {
		t.Fatalf("pending handshakes must not count as sessions: active=%d sessions=%d",
			mgr.Active(), mgr.Stats().Sessions.Load())
	}
	if mgr.Pending() != 2 {
		t.Fatalf("pending = %d, want 2", mgr.Pending())
	}
	// Pending slots must be reclaimed when the handshake times out.
	waitFor(t, "pending handshakes to expire", func() bool { return mgr.Pending() == 0 })
	// A fresh transport is accepted again after the slots were reclaimed.
	if !mgr.HandleTransport(t3) {
		t.Fatal("pending slot was not reclaimed")
	}
}

// ---------------------------------------------------------------- liveness

type dropSwitchTransport struct {
	transport.Transport
	drop *atomic.Bool
}

func (t *dropSwitchTransport) Send(b []byte) error {
	if t.drop.Load() {
		return nil // silently discard like a dead server/path
	}
	return t.Transport.Send(b)
}

func TestDeadPeerTriggersFastReconnect(t *testing.T) {
	serverKP := testKeypair(t)
	srv := startServer(t, serverKP, testSubnet(t), 1280, nil)
	var drop atomic.Bool
	cfg := ClientConfig{
		MTU:              1280,
		Keepalive:        100 * time.Millisecond,
		SessionTimeout:   30 * time.Second,
		HandshakeTimeout: 500 * time.Millisecond,
		Keypair:          testKeypair(t),
		ServerPublic:     serverKP.Public,
		Dial: func() (transport.Transport, error) {
			if drop.Load() {
				return nil, errors.New("peer down")
			}
			tr, err := udp.Dial(srv.addr)
			if err != nil {
				return nil, err
			}
			return &dropSwitchTransport{Transport: tr, drop: &drop}, nil
		},
		Log: discardLogger(),
	}
	client := NewClient(cfg)
	ctun := newFakeTUN()
	assigned := make(chan net.IP, 4)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go client.Run(ctx, ctun, func(a Assignment) {
		select {
		case assigned <- a.IP:
		default:
		}
	})
	waitAssigned(t, assigned)

	// Black-hole the path without closing the transport. The client must
	// notice in a few keepalive intervals (not session_timeout=30 s).
	drop.Store(true)
	start := time.Now()
	waitFor(t, "dead peer to trigger reconnect", func() bool {
		return client.Stats().Reconnects.Load() >= 1
	})
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("dead peer detection took %v", elapsed)
	}
}

// TestClientPreferredIPHonored pins the handshake3 preferred-address hint:
// a client that asks for a free address inside the subnet gets it, while a
// client with no preference still gets the first free pool address.
func TestClientPreferredIPHonored(t *testing.T) {
	serverKP := testKeypair(t)
	srv := startServer(t, serverKP, testSubnet(t), 1280, nil)

	preferred := net.ParseIP("10.77.0.7")
	client, _, assigned := newTestClient(t, srv, testKeypair(t), serverKP.Public, ClientConfig{
		ClientIP: preferred,
	})
	got := waitAssigned(t, assigned)
	if !got.Equal(preferred) {
		t.Fatalf("preferred client assigned %v, want %v", got, preferred)
	}
	_ = client

	defaultClient, _, assigned2 := newTestClient(t, srv, testKeypair(t), serverKP.Public, ClientConfig{})
	got2 := waitAssigned(t, assigned2)
	if !got2.Equal(net.ParseIP("10.77.0.2")) {
		t.Fatalf("default client assigned %v, want 10.77.0.2", got2)
	}
	_ = defaultClient
}

// ---------------------------------------------------------------- session list

func TestManagerSessionsSnapshot(t *testing.T) {
	serverKP := testKeypair(t)
	srv := startServer(t, serverKP, testSubnet(t), 1280, nil)
	client, ctun, assigned := newTestClient(t, srv, testKeypair(t), serverKP.Public, ClientConfig{})
	clientIP := waitAssigned(t, assigned)
	waitFor(t, "server session active", func() bool { return srv.mgr.Active() == 1 })

	list := srv.mgr.Sessions()
	if len(list) != 1 {
		t.Fatalf("sessions = %d, want 1", len(list))
	}
	s := list[0]
	if s.SID == 0 || s.IP != clientIP.String() || s.ClientKey == "" || len(s.KeyFingerprint) != 12 {
		t.Fatalf("unexpected session snapshot: %+v", s)
	}
	if s.RemoteAddr == "" || s.ConnectedAt == 0 || s.LastSeen == 0 {
		t.Fatalf("missing metadata: %+v", s)
	}
	injectClientPacket(ctun, clientIP, net.ParseIP("8.8.8.8"), []byte("list-me"))
	if pkt := srv.readTUNPacket(t); len(pkt) == 0 {
		t.Fatal("packet did not traverse")
	}
	waitFor(t, "session counters update", func() bool {
		l := srv.mgr.Sessions()
		return len(l) == 1 && l[0].RxPackets > 0 && l[0].RxBytes > 0
	})
	_ = client
}

// ---------------------------------------------------------------- stateless cookie

func TestFirstDatagramCookieGateIsStateless(t *testing.T) {
	mgr, err := NewManager(ServerConfig{
		Subnet:           testSubnet(t),
		MTU:              1280,
		Keepalive:        time.Second,
		SessionTimeout:   5 * time.Second,
		HandshakeTimeout: 2 * time.Second,
		Log:              discardLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP("203.0.113.7")
	var replies [][]byte
	reply := func(b []byte) error {
		replies = append(replies, append([]byte(nil), b...))
		return nil
	}
	checkNoState := func(step string) {
		t.Helper()
		if mgr.Pending() != 0 || mgr.Active() != 0 || mgr.Stats().Sessions.Load() != 0 || mgr.Stats().Handshakes.Load() != 0 {
			t.Fatalf("%s allocated state: pending=%d active=%d", step, mgr.Pending(), mgr.Active())
		}
		mgr.mu.Lock()
		byIP := len(mgr.pendingByIP)
		mgr.mu.Unlock()
		if byIP != 0 {
			t.Fatalf("%s left %d pendingByIP entries", step, byIP)
		}
	}

	// Malformed first datagrams are dropped silently without state.
	if mgr.AdmitFirstDatagram(ip, []byte("not-a-handshake"), reply) {
		t.Fatal("malformed first datagram admitted")
	}
	if mgr.AdmitFirstDatagram(ip, make([]byte, 200), reply) {
		t.Fatal("oversized unknown first datagram admitted")
	}
	if len(replies) != 0 {
		t.Fatalf("malformed datagrams drew %d replies", len(replies))
	}
	checkNoState("malformed datagram")

	// A cookie-less handshake1 gets a padded challenge before any state is
	// allocated (the 52 bytes need not be a valid Noise message for this).
	hs1 := make([]byte, handshake1Len)
	if mgr.AdmitFirstDatagram(ip, hs1, reply) {
		t.Fatal("cookie-less handshake1 admitted")
	}
	if len(replies) != 1 || len(replies[0]) != protocol.CookieChallengeLen {
		t.Fatalf("challenge replies = %d (len %d), want 1 x %d", len(replies), len(replies[0]), protocol.CookieChallengeLen)
	}
	cookie := append([]byte(nil), replies[0][:protocol.CookieLen]...)
	if !mgr.validCookie(ip, cookie) {
		t.Fatal("challenge does not carry a valid cookie")
	}
	checkNoState("cookie-less handshake1")

	// A wrong cookie is rejected with a fresh challenge, still no state.
	bad := append(append([]byte(nil), hs1...), make([]byte, protocol.CookieLen)...)
	if mgr.AdmitFirstDatagram(ip, bad, reply) {
		t.Fatal("handshake1 with wrong cookie admitted")
	}
	if len(replies) != 2 {
		t.Fatalf("wrong cookie replies = %d, want 2", len(replies))
	}
	checkNoState("wrong cookie")

	// A valid cookie is admitted; admission itself still allocates nothing
	// (HandleTransport allocates the pending slot afterwards).
	good := append(append([]byte(nil), hs1...), cookie...)
	if !mgr.AdmitFirstDatagram(ip, good, reply) {
		t.Fatal("handshake1 with valid cookie rejected")
	}
	if len(replies) != 2 {
		t.Fatalf("valid cookie got an extra challenge: replies=%d", len(replies))
	}
	checkNoState("valid cookie admission")

	// The cookie is bound to the source IP.
	other := net.ParseIP("203.0.113.8")
	if mgr.AdmitFirstDatagram(other, good, reply) {
		t.Fatal("cookie valid for another IP")
	}
	if len(replies) != 3 {
		t.Fatal("wrong-IP cookie did not get a challenge")
	}
	checkNoState("wrong-IP cookie")

	if mgr.AdmitFirstDatagram(nil, good, reply) {
		t.Fatal("datagram without an IP admitted")
	}
	checkNoState("nil IP")
}

// ---------------------------------------------------------------- migration

func TestMigrationPreservesSession(t *testing.T) {
	serverKP := testKeypair(t)
	srv := startServer(t, serverKP, testSubnet(t), 1280, nil)
	client, ctun, assigned := newTestClient(t, srv, testKeypair(t), serverKP.Public, ClientConfig{})
	clientIP := waitAssigned(t, assigned)
	waitFor(t, "migration capability negotiated", func() bool {
		return client.peerCaps.Load()&uint32(protocol.CapMigration) != 0
	})
	initialHandshake := client.Stats().HandshakeNanos.Load()
	if initialHandshake == 0 {
		t.Fatal("initial handshake duration missing")
	}

	// Break the current carrier: the client should move the existing
	// Noise session to a freshly dialed transport with no new handshake.
	client.ForceTransportError()
	waitFor(t, "session to migrate", func() bool {
		return client.Stats().Migrations.Load() >= 1
	})
	if got := client.Stats().Handshakes.Load(); got != 1 {
		t.Fatalf("migration performed a handshake: handshakes=%d", got)
	}
	if got := client.Stats().Reconnects.Load(); got != 0 {
		t.Fatalf("migration counted as reconnect: %d", got)
	}
	if got := client.Stats().HandshakeNanos.Load(); got != initialHandshake {
		t.Fatal("handshake timestamp changed during migration")
	}
	if !client.IP().Equal(clientIP) {
		t.Fatalf("assigned IP changed: got %v want %v", client.IP(), clientIP)
	}
	waitFor(t, "server pending pool clean after migration", func() bool {
		return srv.mgr.Pending() == 0
	})

	// Keys, replay windows and addresses survived: bidirectional traffic works.
	injectClientPacket(ctun, clientIP, net.ParseIP("8.8.8.8"), []byte("after-migration"))
	if pkt := srv.readTUNPacket(t); !net.IP(pkt[12:16]).Equal(clientIP) {
		t.Fatalf("migrated packet source = %v, want %v", net.IP(pkt[12:16]), clientIP)
	}
	srv.tun.in <- ipv4(net.ParseIP("8.8.8.8"), clientIP, []byte("reply-after-migration"))
	select {
	case pkt := <-ctun.out:
		if len(pkt) != len("reply-after-migration")+20 {
			t.Fatalf("unexpected reply length %d", len(pkt))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reply after migration did not arrive")
	}

	// A second failure migrates again from the new carrier.
	client.ForceTransportError()
	waitFor(t, "second migration", func() bool {
		return client.Stats().Migrations.Load() >= 2
	})
	if got := client.Stats().Handshakes.Load(); got != 1 {
		t.Fatalf("second migration changed handshake count: %d", got)
	}
	injectClientPacket(ctun, clientIP, net.ParseIP("8.8.8.8"), []byte("after-migration-2"))
	if pkt := srv.readTUNPacket(t); !net.IP(pkt[16:20]).Equal(net.ParseIP("8.8.8.8")) {
		t.Fatal("packet after second migration did not arrive")
	}
}

// TestMigrationAcrossTransports moves one authenticated Noise session across
// three concrete carriers — UDP -> raw TCP -> TLS — using MsgMigrate. The
// server must keep a single session and the client must not run another
// handshake; tunnel traffic keeps flowing after every switch.
func TestMigrationAcrossTransports(t *testing.T) {
	serverKP := testKeypair(t)
	mgr, err := NewManager(ServerConfig{
		Keypair:          serverKP,
		Subnet:           testSubnet(t),
		MTU:              1280,
		Keepalive:        time.Second,
		SessionTimeout:   5 * time.Second,
		HandshakeTimeout: 2 * time.Second,
		Log:              discardLogger(),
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
	us.SetOnNewPeer(func(_ netip.AddrPort, tr transport.Transport) bool { return mgr.HandleTransport(tr) })

	rs, err := rawtcp.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rs.SetOnConn(func(tr transport.Transport) bool { return mgr.HandleTransport(tr) })

	certPEM, keyPEM, err := tlsx.GenerateSelfSigned("localhost", 1)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	ts, err := tlsx.Listen("127.0.0.1:0", certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	ts.SetOnConn(func(tr transport.Transport) bool { return mgr.HandleTransport(tr) })

	ctx, cancel := context.WithCancel(context.Background())
	go mgr.TunLoop(ctx)
	t.Cleanup(func() {
		cancel()
		us.Close()
		rs.Close()
		ts.Close()
	})

	carriers := []func() (transport.Transport, error){
		func() (transport.Transport, error) { return udp.Dial(us.Addr().String()) },
		func() (transport.Transport, error) { return rawtcp.Dial(rs.Addr().String()) },
		func() (transport.Transport, error) {
			return tlsx.Dial(ts.Addr().String(), "localhost", nil, true, "chrome")
		},
	}
	var calls atomic.Int32
	dial := func() (transport.Transport, error) {
		i := int(calls.Add(1) - 1)
		if i >= len(carriers) {
			i = len(carriers) - 1
		}
		return carriers[i]()
	}

	client := NewClient(ClientConfig{
		Keypair:          testKeypair(t),
		ServerPublic:     serverKP.Public,
		MTU:              1280,
		Keepalive:        500 * time.Millisecond,
		SessionTimeout:   10 * time.Second,
		HandshakeTimeout: 3 * time.Second,
		Dial:             dial,
		Log:              discardLogger(),
	})
	ctun := newFakeTUN()
	assigned := make(chan net.IP, 4)
	cctx, ccancel := context.WithCancel(context.Background())
	t.Cleanup(ccancel)
	go client.Run(cctx, ctun, func(a Assignment) {
		select {
		case assigned <- a.IP:
		default:
		}
	})
	clientIP := waitAssigned(t, assigned)
	waitFor(t, "migration capability negotiated", func() bool {
		return client.peerCaps.Load()&uint32(protocol.CapMigration) != 0
	})

	checkFlow := func(label string) {
		t.Helper()
		payload := []byte(label)
		injectClientPacket(ctun, clientIP, net.ParseIP("8.8.8.8"), payload)
		select {
		case pkt := <-tun.out:
			if !bytes.Equal(pkt[20:], payload) {
				t.Fatalf("%s: server payload = %q, want %q", label, pkt[20:], payload)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: client->server packet did not arrive", label)
		}
		reply := []byte("reply-" + label)
		tun.in <- ipv4(net.ParseIP("8.8.8.8"), clientIP, reply)
		select {
		case pkt := <-ctun.out:
			if !bytes.Equal(pkt[20:], reply) {
				t.Fatalf("%s: client payload = %q, want %q", label, pkt[20:], reply)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: server->client packet did not arrive", label)
		}
	}

	checkFlow("udp")
	if got := calls.Load(); got != 1 {
		t.Fatalf("initial connection used %d dials, want 1", got)
	}

	for i, label := range []string{"rawtcp", "tls"} {
		client.ForceTransportError()
		wantMigrations := uint64(i + 1)
		waitFor(t, "migration to "+label, func() bool {
			return client.Stats().Migrations.Load() >= wantMigrations
		})
		if got := calls.Load(); got != int32(i+2) {
			t.Fatalf("after moving to %s: dial calls = %d, want %d", label, got, i+2)
		}
		waitFor(t, "server pending clean after "+label, func() bool {
			return mgr.Pending() == 0
		})
		if got := mgr.Active(); got != 1 {
			t.Fatalf("after moving to %s: active server sessions = %d, want 1", label, got)
		}
		if got := client.Stats().Handshakes.Load(); got != 1 {
			t.Fatalf("after moving to %s: handshakes = %d, want 1", label, got)
		}
		checkFlow(label)
	}
}

// firstFrameTransport remembers the first frame sent on a carrier so a test
// can replay it from another path.
type firstFrameTransport struct {
	transport.Transport
	mu    sync.Mutex
	first []byte
}

func (f *firstFrameTransport) Send(b []byte) error {
	f.mu.Lock()
	if f.first == nil {
		f.first = append([]byte(nil), b...)
	}
	f.mu.Unlock()
	return f.Transport.Send(b)
}

func (f *firstFrameTransport) FirstFrame() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.first...)
}

// TestMigrationRejectsReplayedFrame replays a captured MsgMigrate frame from
// a different path. The AEAD tag is valid, but the sequence number was already
// consumed by the authenticated session, so the server must leave the current
// carrier untouched and reject the placeholder.
func TestMigrationRejectsReplayedFrame(t *testing.T) {
	serverKP := testKeypair(t)
	srv := startServer(t, serverKP, testSubnet(t), 1280, nil)
	capturedCh := make(chan *firstFrameTransport, 1)
	var dialCalls atomic.Int32
	client := NewClient(ClientConfig{
		Keypair:          testKeypair(t),
		ServerPublic:     serverKP.Public,
		MTU:              1280,
		Keepalive:        500 * time.Millisecond,
		SessionTimeout:   10 * time.Second,
		HandshakeTimeout: 3 * time.Second,
		Dial: func() (transport.Transport, error) {
			tr, err := udp.Dial(srv.addr)
			if err != nil {
				return nil, err
			}
			if dialCalls.Add(1) == 2 {
				ct := &firstFrameTransport{Transport: tr}
				capturedCh <- ct
				return ct, nil
			}
			return tr, nil
		},
		Log: discardLogger(),
	})
	ctun := newFakeTUN()
	assigned := make(chan net.IP, 4)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go client.Run(ctx, ctun, func(a Assignment) {
		select {
		case assigned <- a.IP:
		default:
		}
	})
	clientIP := waitAssigned(t, assigned)
	waitFor(t, "migration capability negotiated", func() bool {
		return client.peerCaps.Load()&uint32(protocol.CapMigration) != 0
	})

	client.ForceTransportError()
	waitFor(t, "session to migrate", func() bool {
		return client.Stats().Migrations.Load() >= 1
	})
	var capTr *firstFrameTransport
	select {
	case capTr = <-capturedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("migration transport was not dialed")
	}
	frame := capTr.FirstFrame()
	if len(frame) == 0 {
		t.Fatal("no migration frame was captured")
	}

	replay, err := udp.Dial(srv.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	if err := replay.Send(frame); err != nil {
		t.Fatal(err)
	}
	// The server processes the replay synchronously on localhost; give it a
	// moment, then verify the real session was not disturbed.
	time.Sleep(250 * time.Millisecond)
	if got := client.Stats().Migrations.Load(); got != 1 {
		t.Fatalf("replayed frame moved the session: migrations=%d", got)
	}
	if got := client.Stats().Reconnects.Load(); got != 0 {
		t.Fatalf("replayed frame caused reconnect: reconnects=%d", got)
	}
	waitFor(t, "server pending pool clean after replay", func() bool {
		return srv.mgr.Pending() == 0
	})
	if got := srv.mgr.Active(); got != 1 {
		t.Fatalf("active sessions after replay = %d, want 1", got)
	}

	// Data still flows over the legitimate migrated carrier.
	injectClientPacket(ctun, clientIP, net.ParseIP("8.8.8.8"), []byte("after-replay"))
	select {
	case pkt := <-srv.tun.out:
		if !bytes.Equal(pkt[20:], []byte("after-replay")) {
			t.Fatalf("payload = %q", pkt[20:])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("packet after rejected replay did not arrive")
	}
}

// ---------------------------------------------------------------- key epochs

func makeEpoch(t *testing.T) (client, server *Keys, tag [4]byte) {
	t.Helper()
	ckp, skp := testKeypair(t), testKeypair(t)
	ch, _ := crypto.NewClientHandshake(ckp, skp.Public)
	sh, _ := crypto.NewServerHandshake(skp)
	m1, _, _, _ := ch.Write(nil)
	if _, _, _, err := sh.Read(m1); err != nil {
		t.Fatal(err)
	}
	m2, _, _, _ := sh.Write(nil)
	if _, _, _, err := ch.Read(m2); err != nil {
		t.Fatal(err)
	}
	m3, c2sC, s2cC, _ := ch.Write(nil)
	_, c2sS, s2cS, err := sh.Read(m3)
	if err != nil {
		t.Fatal(err)
	}
	copy(tag[:], "TAG!")
	return newKeys(true, c2sC, s2cC), newKeys(false, c2sS, s2cS), tag
}

func TestClientKeyEpochGrace(t *testing.T) {
	oldC, oldS, tag := makeEpoch(t)
	newC, newS, _ := makeEpoch(t)
	c := &Client{keys: oldC, tag: tag, pendingKeys: newC}

	// A frame from the server encrypted under the pending (new) keys
	// confirms the rekey and promotes the pending epoch.
	confirm, _ := newS.seal(tag, protocol.MsgRekeyAck, nil, nil)
	f, fromPrev, fromPending, err := c.openFrame(confirm)
	if err != nil || !fromPending || fromPrev || f.Type != protocol.MsgRekeyAck {
		t.Fatalf("pending epoch open: prev=%v pending=%v err=%v", fromPrev, fromPending, err)
	}
	c.promotePendingKeys()
	if c.keys != newC || c.prevKeys != oldC {
		t.Fatal("promotion did not swap epochs correctly")
	}
	// A reordered frame still encrypted with the old epoch must open via grace.
	lateOld, _ := oldS.seal(tag, protocol.MsgData, []byte("late"), nil)
	f2, fromPrev, fromPending, err := c.openFrame(lateOld)
	if err != nil || !fromPrev || fromPending || string(f2.Payload) != "late" {
		t.Fatalf("previous epoch open: prev=%v pending=%v err=%v payload=%q", fromPrev, fromPending, err, f2.Payload)
	}
	if c.stats.PrevKeyOpens.Load() != 0 {
		// Counter is incremented in handleFrame, not openFrame.
	}
	// After the grace period the old epoch is no longer attempted.
	c.prevKeysUntil = time.Now().Add(-time.Second)
	lateOld2, _ := oldS.seal(tag, protocol.MsgData, []byte("too-late"), nil)
	if _, _, _, err := c.openFrame(lateOld2); err == nil {
		t.Fatal("expired previous epoch must not decrypt")
	}
}
