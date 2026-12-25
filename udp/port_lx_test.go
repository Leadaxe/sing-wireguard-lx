package udp

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

type plainListener struct{}

func (plainListener) UDPListenerControl() control.Func { return nil }

func (plainListener) WatchUDPEgress(string, logger.Logger, func(netip.Prefix, control.Func) (func(), error)) func() {
	return func() {}
}

// A server that never answers sees the port of every initiation: the same one
// after a suspend and after a rebind, another one after RebindFresh.
func TestPortIsKept(t *testing.T) {
	for name, mode := range map[string]socketMode{"listening": modeListen, "connected": modeConnected} {
		t.Run(name, func(t *testing.T) {
			server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			var private, public [32]byte
			rand.Read(private[:])
			rand.Read(public[:])
			device, err := wireguard.NewDevice(wireguard.Options[struct{}]{Logger: logger.NOP(), PrivateKey: private, MTU: 1280, Workers: 1})
			if err != nil {
				t.Fatal(err)
			}
			link := NewLink(t.Context(), device, Options{Logger: logger.NOP(), Listener: plainListener{}}, 0)
			defer link.Close()
			err = device.SetPeers([]wireguard.PeerOptions{{
				PublicKey: public, Endpoint: link.Endpoint(M.SocksaddrFromNet(server.LocalAddr()), [3]byte{}),
			}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			link.transport.mode = mode
			port := func() uint16 {
				t.Helper()
				device.Peer(public).Restart()
				server.SetReadDeadline(time.Now().Add(5 * time.Second))
				_, source, err := server.ReadFromUDPAddrPort(make([]byte, 2048))
				if err != nil {
					t.Fatal(err)
				}
				return source.Port()
			}
			if err = link.Start(); err != nil {
				t.Fatal(err)
			}
			first := port()
			if err = link.Rebind(); err != nil {
				t.Fatal(err)
			}
			if again := port(); again != first {
				t.Errorf("port %d after a rebind, was %d", again, first)
			}
			link.Suspend()
			device.DropSessions()
			if err = link.Start(); err != nil {
				t.Fatal(err)
			}
			if again := port(); again != first {
				t.Errorf("port %d after a suspend, was %d", again, first)
			}
			if err = link.RebindFresh(); err != nil {
				t.Fatal(err)
			}
			if fresh := port(); fresh == first {
				t.Errorf("port %d is not a fresh one", fresh)
			}
		})
	}
}

// An initiation that is still resolving the peer when the socket is reopened is
// not lost with it: it goes out on the new one, long before the 5 seconds after
// which the protocol repeats it.
func TestInitiationCutByRebind(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	var private, public [32]byte
	rand.Read(private[:])
	rand.Read(public[:])
	device, err := wireguard.NewDevice(wireguard.Options[struct{}]{Logger: logger.NOP(), PrivateKey: private, MTU: 1280, Workers: 1})
	if err != nil {
		t.Fatal(err)
	}
	resolving := make(chan struct{}, 8)
	link := NewLink(t.Context(), device, Options{Logger: logger.NOP(), Listener: plainListener{}, Lookup: func(ctx context.Context, _ string) ([]netip.Addr, error) {
		resolving <- struct{}{}
		select { // the first one ends with its socket
		case <-ctx.Done():
		case <-time.After(50 * time.Millisecond):
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}}, 0)
	defer link.Close()
	address := M.SocksaddrFromNet(server.LocalAddr())
	err = device.SetPeers([]wireguard.PeerOptions{{
		PublicKey: public, Endpoint: link.Endpoint(M.ParseSocksaddrHostPort("server.test", address.Port), [3]byte{}),
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = link.Start(); err != nil {
		t.Fatal(err)
	}
	device.Peer(public).Restart()
	<-resolving
	if err = link.Rebind(); err != nil {
		t.Fatal(err)
	}
	server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err = server.ReadFromUDPAddrPort(make([]byte, 2048)); err != nil {
		t.Fatal("the initiation is not repeated: ", err)
	}
}

// Every packet given while the socket is being replaced goes out, on the old one
// or on the new one.
func TestDataDuringRebind(t *testing.T) {
	for name, mode := range map[string]socketMode{"listening": modeListen, "connected": modeConnected} {
		t.Run(name, func(t *testing.T) {
			server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			device, err := wireguard.NewDevice(wireguard.Options[struct{}]{Logger: logger.NOP(), PrivateKey: [32]byte{1}, MTU: 1280, Workers: 1})
			if err != nil {
				t.Fatal(err)
			}
			link := NewLink(t.Context(), device, Options{Logger: logger.NOP(), Listener: plainListener{}}, 0)
			defer link.Close()
			endpoint := link.Endpoint(M.SocksaddrFromNet(server.LocalAddr()), [3]byte{})
			link.transport.mode = mode
			if err = link.Start(); err != nil {
				t.Fatal(err)
			}
			const count = 1000
			sent := make(chan error, 1)
			go func() {
				var failed error
				for i := range uint32(count) {
					err := endpoint.Send([]*buf.Buffer{buf.As(binary.LittleEndian.AppendUint32(nil, i))})
					if err != nil && failed == nil {
						failed = err
					}
					time.Sleep(200 * time.Microsecond)
				}
				sent <- failed
			}()
			received := make(chan int, 1)
			go func() {
				seen := make(map[uint32]bool)
				buffer := make([]byte, 16)
				for len(seen) < count {
					server.SetReadDeadline(time.Now().Add(2 * time.Second))
					size, _, err := server.ReadFromUDPAddrPort(buffer)
					if err != nil {
						break
					}
					if size == 4 {
						seen[binary.LittleEndian.Uint32(buffer)] = true
					}
				}
				received <- len(seen)
			}()
			for rebinding := true; rebinding; {
				select {
				case err = <-sent:
					rebinding = false
				default:
					if err := link.Rebind(); err != nil {
						t.Fatal(err)
					}
					time.Sleep(time.Millisecond)
				}
			}
			if err != nil {
				t.Error("a send failed: ", err)
			}
			if actual := <-received; actual != count {
				t.Errorf("%d packets of %d arrived", actual, count)
			}
		})
	}
}
