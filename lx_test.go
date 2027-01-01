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

// initiationEndpoint keeps the initiations.
type initiationEndpoint struct {
	silentEndpoint
	packets chan []byte
}

func (e *initiationEndpoint) SendInitiation(packet *buf.Buffer) error {
	e.packets <- append([]byte(nil), packet.Bytes()...)
	packet.Release()
	return nil
}

func TestShortIndices(t *testing.T) {
	t.Parallel()
	for _, short := range []bool{true, false} {
		device, err := wireguard.NewDevice(wireguard.Options[struct{}]{
			Logger: logger.NOP(), PrivateKey: [32]byte{1}, MTU: 1280, Workers: 1, ShortIndices: short,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer device.Close()
		endpoint := &initiationEndpoint{packets: make(chan []byte, 1)}
		err = device.SetPeers([]wireguard.PeerOptions{{PublicKey: [32]byte{9}, Endpoint: endpoint}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		device.Start()
		var high byte
		for range 32 {
			device.Peer([32]byte{9}).Restart()
			high |= (<-endpoint.packets)[7]
		}
		if (high == 0) != short { // by chance once in 2^256
			t.Fatal("the high byte of the index: ", high, ", short: ", short)
		}
	}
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

// A new socket repeats the initiation that waits for its answer: once for a
// series of sockets, never without one, and only after a second where the answer
// still finds the socket.
func TestSocketReplaced(t *testing.T) {
	t.Parallel()
	device, endpoint, expect := newSilentDevice(t)
	device.SocketReplaced(true, false)
	expect(0)
	device.Peer([32]byte{9}).RequestHandshake()
	expect(1)
	for range 10 {
		device.SocketReplaced(true, false)
	}
	expect(2)
	for range 10 {
		device.SocketReplaced(false, false)
	}
	expect(2)
	time.Sleep(400 * time.Millisecond)
	expect(3)
	endpoint.access.Lock()
	defer endpoint.access.Unlock()
	if gap := endpoint.initiations[2].Sub(endpoint.initiations[1]); gap < 900*time.Millisecond {
		t.Errorf("the answer has had only %v", gap)
	}
}

// The repetitions that are hastened come a second apart, and the one after them
// after RekeyTimeout.
func TestHastenRetries(t *testing.T) {
	t.Parallel()
	device, endpoint, _ := newSilentDevice(t)
	device.HastenRetries(2)
	device.Peer([32]byte{9}).RequestHandshake()
	time.Sleep(4500 * time.Millisecond)
	endpoint.access.Lock()
	defer endpoint.access.Unlock()
	if count := len(endpoint.initiations); count != 3 {
		t.Fatalf("%d initiations in 4.5 seconds, expected 3", count)
	}
	for i := 1; i < 3; i++ {
		if gap := endpoint.initiations[i].Sub(endpoint.initiations[i-1]); gap < 900*time.Millisecond || gap > 1500*time.Millisecond {
			t.Errorf("repetition %d came after %v", i, gap)
		}
	}
}

// countingEndpoint counts the initiations.
type countingEndpoint struct {
	wireguard.Endpoint
	initiations atomic.Int32
}

func (e *countingEndpoint) SendInitiation(packet *buf.Buffer) error {
	e.initiations.Add(1)
	return e.Endpoint.SendInitiation(packet)
}

// newCountedPair returns a client with a session on a server.
func newCountedPair(t *testing.T) *countedPair {
	t.Helper()
	client, server := newNode(t, 1), newNode(t, 1)
	clientIP, serverIP := netip.MustParsePrefix("fd00::1/128"), netip.MustParsePrefix("fd00::2/128")
	endpoint := &countingEndpoint{Endpoint: client.transport.Endpoint(M.ParseSocksaddrHostPort("127.0.0.1", server.port), [3]byte{})}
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
	return &countedPair{client: client, server: server, endpoint: endpoint, clientIP: clientIP.Addr(), serverIP: serverIP.Addr()}
}

type countedPair struct {
	client, server     *node
	endpoint           *countingEndpoint
	clientIP, serverIP netip.Addr
}

// write sends a packet that gets no answer.
func (p *countedPair) write() {
	packet := make([]byte, 40)
	packet[0], packet[6] = 0x60, 59
	copy(packet[8:], p.clientIP.AsSlice())
	copy(packet[24:], p.serverIP.AsSlice())
	p.client.WritePackets([][]byte{packet})
}

func (p *countedPair) active() bool { return p.client.Peer(p.server.public).Active() }

func (p *countedPair) expect(t *testing.T, after time.Duration, count int32) {
	t.Helper()
	time.Sleep(after)
	if actual := p.endpoint.initiations.Load(); actual != count {
		t.Fatalf("%d initiations, expected %d", actual, count)
	}
}

// The first data on a new socket takes a handshake along, once for the socket;
// the session is kept, and a second lies between two handshakes.
func TestDataOnNewSocket(t *testing.T) {
	t.Parallel()
	p := newCountedPair(t)
	p.expect(t, 1100*time.Millisecond, 1)
	p.client.SocketReplaced(false, false) // the packet of the exchange has no answer
	p.expect(t, 400*time.Millisecond, 2)
	time.Sleep(700 * time.Millisecond)
	p.client.SocketReplaced(false, false)
	p.expect(t, 400*time.Millisecond, 2) // nothing sent since
	p.write()
	if !p.active() {
		t.Fatal("the session was dropped")
	}
	p.expect(t, 400*time.Millisecond, 3)
	p.write()
	p.expect(t, 1100*time.Millisecond, 3) // one for a socket
	p.client.SocketReplaced(false, false)
	p.write()
	p.expect(t, 200*time.Millisecond, 4)
	p.client.SocketReplaced(false, false)
	p.write()
	p.expect(t, 300*time.Millisecond, 4) // less than a second after the last
	p.expect(t, 900*time.Millisecond, 5)
}

// On a new socket in the same network a session made a moment ago goes on
// without a handshake while the server answers, and has a second to do so.
func TestDataInSameNetwork(t *testing.T) {
	t.Parallel()
	p := newCountedPair(t)
	p.client.SocketReplaced(false, true)
	p.write()
	exchange(t, p.server, p.client, p.serverIP, p.clientIP) // the answer
	p.expect(t, 1300*time.Millisecond, 1)
	p.client.SocketReplaced(false, true)
	p.write()
	p.expect(t, 700*time.Millisecond, 1)
	p.expect(t, 700*time.Millisecond, 2) // no answer
	time.Sleep(700 * time.Millisecond)
	// A change that no data has met yet is not forgotten by an update that follows.
	p.client.SocketReplaced(false, false)
	p.client.SocketReplaced(false, true)
	p.write()
	p.expect(t, 400*time.Millisecond, 3)
}

// The mark of a new socket ends with a sleep. The session outlives it only where
// the server has been asked about it in this network.
func TestSleepOnNewSocket(t *testing.T) {
	t.Parallel()
	p := newCountedPair(t)
	exchange(t, p.server, p.client, p.serverIP, p.clientIP)
	p.client.SocketReplaced(false, true)
	p.client.Suspend()
	p.client.Start()
	if !p.active() {
		t.Fatal("the session was dropped in the same network")
	}
	p.write()
	p.expect(t, 1300*time.Millisecond, 1) // the mark is gone, 15 seconds again
	exchange(t, p.server, p.client, p.serverIP, p.clientIP)
	p.client.SocketReplaced(false, false)
	p.client.Suspend()
	p.client.Start()
	if p.active() {
		t.Fatal("the session of the last network was kept")
	}
	p.write()
	p.expect(t, 400*time.Millisecond, 2)
}
