package udp

import (
	"crypto/rand"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-wireguard"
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
