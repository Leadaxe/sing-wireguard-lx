//go:build !windows

package udp

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// A send that hangs holds the replacement of its socket back for a moment only,
// and ends with the socket; the next one goes out on the new socket.
func TestRebindOverStuckSend(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	stuck := &stuckConn{writing: make(chan struct{}, 1), closed: make(chan struct{})}
	listen, first := listenSocket, true
	defer func() { listenSocket = listen }()
	listenSocket = func(ctx context.Context, network string, address netip.AddrPort, listenerControl control.Func, options N.ReadWaitOptions) (*Socket, error) {
		if first && network == "udp4" {
			first = false
			return newSocket(stuck, options), nil
		}
		return listen(ctx, network, address, listenerControl, options)
	}
	device, err := wireguard.NewDevice(wireguard.Options[struct{}]{Logger: logger.NOP(), PrivateKey: [32]byte{1}, MTU: 1280, Workers: 1})
	if err != nil {
		t.Fatal(err)
	}
	link := NewLink(t.Context(), device, Options{Logger: logger.NOP(), Listener: plainListener{}}, 0)
	endpoint := link.Endpoint(M.SocksaddrFromNet(server.LocalAddr()), [3]byte{})
	link.transport.mode = modeListen
	if err = link.Start(); err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	sent := make(chan error, 2)
	send := func() { sent <- endpoint.Send([]*buf.Buffer{buf.As([]byte("data"))}) }
	go send()
	<-stuck.writing
	rebound := make(chan error, 1)
	go func() { rebound <- link.Rebind() }()
	select {
	case err = <-rebound:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		stuck.Close()
		t.Fatal("the replacement waits for a send that hangs")
	}
	if err = <-sent; err == nil {
		t.Error("the send that hung reports success")
	}
	if send(); <-sent != nil {
		t.Error("no send on the new socket")
	}
	server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err = server.ReadFromUDPAddrPort(make([]byte, 16)); err != nil {
		t.Error(err)
	}
}
