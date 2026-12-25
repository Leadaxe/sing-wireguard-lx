package wireguard_test

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

// silentEndpoint counts the initiations and answers nothing.
type silentEndpoint struct {
	access      sync.Mutex
	initiations []time.Time
}

func (e *silentEndpoint) Send(packets []*buf.Buffer) error { buf.ReleaseMulti(packets); return nil }
func (e *silentEndpoint) Authenticated(wireguard.Source)   {}
func (e *silentEndpoint) SendInitiation(packet *buf.Buffer) error {
	packet.Release()
	e.access.Lock()
	defer e.access.Unlock()
	e.initiations = append(e.initiations, time.Now())
	return nil
}

func (e *silentEndpoint) count() int {
	e.access.Lock()
	defer e.access.Unlock()
	return len(e.initiations)
}

func TestTimingsLimitAttempts(t *testing.T) {
	t.Parallel()
	device, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger: logger.NOP(), PrivateKey: [32]byte{1}, MTU: 1280, Workers: 1,
		Timings: wireguard.Timings{
			RekeyTimeout:         wireguard.Range{Min: 1, Max: 1},
			MaxHandshakeAttempts: wireguard.Range{Min: 1, Max: 1},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	endpoint := new(silentEndpoint)
	err = device.SetPeers([]wireguard.PeerOptions{{
		PublicKey: [32]byte{9}, Endpoint: endpoint,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	device.Start()
	if !device.Peer([32]byte{9}).RequestHandshake() {
		t.Fatal("the handshake was not started")
	}
	if device.Peer([32]byte{9}).RequestHandshake() {
		t.Fatal("a second handshake was started next to the first")
	}
	time.Sleep(6 * time.Second)
	if count := endpoint.count(); count != 3 { // the limit and two more, as amneziawg-go
		t.Fatalf("%d initiations, want 3", count)
	}
}

func TestRequestHandshakeKeepsSession(t *testing.T) {
	t.Parallel()
	client, server := newNode(t, 1), newNode(t, 1)
	clientIP, serverIP := netip.MustParsePrefix("fd00::1/128"), netip.MustParsePrefix("fd00::2/128")
	for _, side := range []struct {
		local, remote *node
		allowed       netip.Prefix
		address       M.Socksaddr
	}{{server, client, clientIP, M.Socksaddr{}}, {client, server, serverIP, M.ParseSocksaddrHostPort("127.0.0.1", server.port)}} {
		err := side.local.SetPeers([]wireguard.PeerOptions{{
			PublicKey: side.remote.public, AllowedIPs: []netip.Prefix{side.allowed},
			Endpoint: side.local.transport.Endpoint(side.address, [3]byte{}),
		}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		side.local.Start()
	}
	exchange(t, client, server, clientIP.Addr(), serverIP.Addr())
	peer := client.Peer(server.public)
	peer.RequestHandshake()
	if !peer.Active() {
		t.Fatal("the session was dropped")
	}
	exchange(t, client, server, clientIP.Addr(), serverIP.Addr())
}

func TestRangePick(t *testing.T) {
	t.Parallel()
	seen := make(map[uint32]bool)
	for range 200 {
		seen[wireguard.Range{Min: 3, Max: 5}.Pick()] = true
	}
	if len(seen) != 3 || !seen[3] || !seen[4] || !seen[5] {
		t.Fatalf("picked %v", seen)
	}
}

func newSilentDevice(t *testing.T) (*wireguard.Device[struct{}], *silentEndpoint, func(count int)) {
	t.Helper()
	device, err := wireguard.NewDevice(wireguard.Options[struct{}]{Logger: logger.NOP(), PrivateKey: [32]byte{1}, MTU: 1280, Workers: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { device.Close() })
	endpoint := new(silentEndpoint)
	err = device.SetPeers([]wireguard.PeerOptions{{PublicKey: [32]byte{9}, Endpoint: endpoint}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	device.Start()
	return device, endpoint, func(count int) {
		t.Helper()
		time.Sleep(400 * time.Millisecond)
		if actual := endpoint.count(); actual != count {
			t.Fatalf("%d initiations, expected %d", actual, count)
		}
	}
}

// A new socket repeats the initiation whose answer is lost: once for a series of
// sockets and never without one, and later when the answer still finds the socket.
func TestSocketReplaced(t *testing.T) {
	t.Parallel()
	device, endpoint, expect := newSilentDevice(t)
	device.SocketReplaced(true)
	expect(0)
	device.Peer([32]byte{9}).RequestHandshake()
	expect(1)
	for range 10 {
		device.SocketReplaced(true)
	}
	expect(2)
	for range 10 {
		device.SocketReplaced(false)
	}
	expect(3)
	device.Peer([32]byte{9}).Restart()
	time.Sleep(50 * time.Millisecond)
	device.SocketReplaced(false)
	time.Sleep(100 * time.Millisecond)
	if actual := endpoint.count(); actual != 4 {
		t.Fatalf("%d initiations, expected 4: the answer has had no time", actual)
	}
	expect(5)
}

// After a new socket one requested handshake does not wait for the 5 seconds
// between initiations; the next one does.
func TestRequestHandshakeAfterNewSocket(t *testing.T) {
	t.Parallel()
	client, server := newNode(t, 1), newNode(t, 1)
	clientIP, serverIP := netip.MustParsePrefix("fd00::1/128"), netip.MustParsePrefix("fd00::2/128")
	var sessions atomic.Int32
	for _, side := range []struct {
		local, remote *node
		allowed       netip.Prefix
		address       M.Socksaddr
	}{{server, client, clientIP, M.Socksaddr{}}, {client, server, serverIP, M.ParseSocksaddrHostPort("127.0.0.1", server.port)}} {
		options := wireguard.PeerOptions{
			PublicKey: side.remote.public, AllowedIPs: []netip.Prefix{side.allowed},
			Endpoint: side.local.transport.Endpoint(side.address, [3]byte{}),
		}
		if side.local == client {
			options.OnSession = func() *buf.Buffer { sessions.Add(1); return nil }
		}
		if err := side.local.SetPeers([]wireguard.PeerOptions{options}, nil); err != nil {
			t.Fatal(err)
		}
		side.local.Start()
	}
	exchange(t, client, server, clientIP.Addr(), serverIP.Addr())
	peer := client.Peer(server.public)
	expect := func(count int32) {
		t.Helper()
		time.Sleep(400 * time.Millisecond)
		if actual := sessions.Load(); actual != count {
			t.Fatalf("%d sessions, expected %d", actual, count)
		}
	}
	expect(1)
	peer.RequestHandshake() // waits for its time
	expect(1)
	client.SocketReplaced(false)
	expect(1) // a new socket alone starts nothing
	peer.RequestHandshake()
	expect(2)
	peer.RequestHandshake()
	expect(2)
}

// mutedEndpoint loses everything while it is muted and counts the initiations.
type mutedEndpoint struct {
	wireguard.Endpoint
	muted       atomic.Bool
	initiations atomic.Int32
}

func (e *mutedEndpoint) Send(packets []*buf.Buffer) error {
	if e.muted.Load() {
		buf.ReleaseMulti(packets)
		return nil
	}
	return e.Endpoint.Send(packets)
}

func (e *mutedEndpoint) SendInitiation(packet *buf.Buffer) error {
	e.initiations.Add(1)
	if e.muted.Load() {
		packet.Release()
		return nil
	}
	return e.Endpoint.SendInitiation(packet)
}

// A server that says nothing to the session after a new socket gets a handshake
// after a second, once for the socket; the session is kept.
func TestSilenceAfterNewSocket(t *testing.T) {
	t.Parallel()
	client, server := newNode(t, 1), newNode(t, 1)
	clientIP, serverIP := netip.MustParsePrefix("fd00::1/128"), netip.MustParsePrefix("fd00::2/128")
	endpoint := &mutedEndpoint{Endpoint: client.transport.Endpoint(M.ParseSocksaddrHostPort("127.0.0.1", server.port), [3]byte{})}
	for _, side := range []struct {
		local    *node
		public   [32]byte
		allowed  netip.Prefix
		endpoint wireguard.Endpoint
	}{{server, client.public, clientIP, server.transport.Endpoint(M.Socksaddr{}, [3]byte{})}, {client, server.public, serverIP, endpoint}} {
		err := side.local.SetPeers([]wireguard.PeerOptions{{
			PublicKey: side.public, AllowedIPs: []netip.Prefix{side.allowed}, Endpoint: side.endpoint,
		}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		side.local.Start()
	}
	exchange(t, client, server, clientIP.Addr(), serverIP.Addr())
	write := func() {
		packet := make([]byte, 40)
		packet[0], packet[6] = 0x60, 59
		copy(packet[8:], clientIP.Addr().AsSlice())
		copy(packet[24:], serverIP.Addr().AsSlice())
		client.WritePackets([][]byte{packet})
	}
	expect := func(after time.Duration, count int32) {
		t.Helper()
		time.Sleep(after)
		if actual := endpoint.initiations.Load(); actual != count {
			t.Fatalf("%d initiations, expected %d", actual, count)
		}
	}
	endpoint.muted.Store(true)
	write()
	expect(1500*time.Millisecond, 1) // the same socket: 15 seconds
	client.SocketReplaced(false)
	expect(1500*time.Millisecond, 1) // nothing sent
	endpoint.muted.Store(false)
	client.SocketReplaced(false)
	endpoint.muted.Store(true)
	write()
	expect(500*time.Millisecond, 1)
	endpoint.muted.Store(false)
	if !client.Peer(server.public).Active() {
		t.Fatal("the session was dropped")
	}
	expect(time.Second, 2)
	endpoint.muted.Store(true)
	write()
	expect(1500*time.Millisecond, 2) // one for a socket
}
