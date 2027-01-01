//go:build !windows

package udp

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"syscall"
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
	link := NewLink(t.Context(), device, Options{Logger: logger.NOP()}, 0)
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

func newDeafLink(t *testing.T) (*Link[struct{}], wireguard.Endpoint) {
	t.Helper()
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	device, err := wireguard.NewDevice(wireguard.Options[struct{}]{Logger: logger.NOP(), PrivateKey: [32]byte{1}, MTU: 1280, Workers: 1})
	if err != nil {
		t.Fatal(err)
	}
	link := NewLink(t.Context(), device, Options{Logger: logger.NOP()}, 0)
	t.Cleanup(func() { link.Close() })
	endpoint := link.Endpoint(M.SocksaddrFromNet(server.LocalAddr()), [3]byte{})
	link.transport.mode = modeListen
	return link, endpoint
}

// The first bind has failed: RebindFresh says so, and opens the socket once it can.
func TestRebindFreshAfterFailedStart(t *testing.T) {
	listen, failing := listenSocket, true
	defer func() { listenSocket = listen }()
	listenSocket = func(ctx context.Context, network string, address netip.AddrPort, listenerControl control.Func, options N.ReadWaitOptions) (*Socket, error) {
		if failing {
			return nil, syscall.EPERM
		}
		return listen(ctx, network, address, listenerControl, options)
	}
	link, endpoint := newDeafLink(t)
	if link.RebindFresh() == nil {
		t.Error("a link that is not started reports a socket")
	}
	if link.Start() == nil {
		t.Fatal("started without a socket")
	}
	if link.RebindFresh() == nil {
		t.Error("the socket is not open")
	}
	failing = false
	if err := link.RebindFresh(); err != nil {
		t.Fatal(err)
	}
	if err := endpoint.Send([]*buf.Buffer{buf.As([]byte("data"))}); err != nil {
		t.Error(err)
	}
}

// A rebind has failed: the device goes on, so its next initiation can open the
// socket, and a suspend does not wait for anything.
func TestRebindFreshAfterFailedRebind(t *testing.T) {
	listen, failing := listenSocket, false
	defer func() { listenSocket = listen }()
	listenSocket = func(ctx context.Context, network string, address netip.AddrPort, listenerControl control.Func, options N.ReadWaitOptions) (*Socket, error) {
		if failing {
			return nil, syscall.EPERM
		}
		return listen(ctx, network, address, listenerControl, options)
	}
	link, endpoint := newDeafLink(t)
	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	failing = true
	if link.Rebind() == nil {
		t.Fatal("rebound without a socket")
	}
	if link.state != linkRunning {
		t.Error("the device is suspended")
	}
	if endpoint.Send([]*buf.Buffer{buf.As([]byte("data"))}) == nil {
		t.Error("sent without a socket")
	}
	failing = false
	if err := link.RebindFresh(); err != nil {
		t.Fatal(err)
	}
	if err := endpoint.Send([]*buf.Buffer{buf.As([]byte("data"))}); err != nil {
		t.Error(err)
	}
	failing = true
	if link.Rebind() == nil {
		t.Fatal("rebound without a socket")
	}
	link.Suspend()
	failing = false
	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	if err := endpoint.Send([]*buf.Buffer{buf.As([]byte("data"))}); err != nil {
		t.Error(err)
	}
}

// The last port is taken on one family only: both move to another one, where one
// socket would be left without its family otherwise.
func TestRebindOverBusyFamily(t *testing.T) {
	link, _ := newDeafLink(t)
	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	if link.transport.current.Load().sockets[1] == nil {
		t.Skip("no IPv6")
	}
	previous := link.lastPort
	link.Suspend()
	busy, err := net.ListenUDP("udp6", &net.UDPAddr{Port: int(previous)})
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if err = link.Start(); err != nil {
		t.Fatal(err)
	}
	sockets := link.transport.current.Load().sockets
	if sockets[0] == nil || sockets[1] == nil {
		t.Fatal("a family is lost")
	}
	if link.lastPort == previous {
		t.Error("the port is the busy one")
	}
}

// A rebind the transport asks for keeps the port RebindFresh has moved to; one that
// was asked for by a socket already replaced does nothing.
func TestRebindKeepsFreshPort(t *testing.T) {
	link, _ := newDeafLink(t)
	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	first := link.lastPort
	replaced := link.transport.current.Load().ctx
	if err := link.RebindFresh(); err != nil {
		t.Fatal(err)
	}
	fresh, current := link.lastPort, link.transport.current.Load()
	if fresh == first {
		t.Fatal("the port is the same")
	}
	link.rebind(replaced)
	if link.transport.current.Load() != current {
		t.Error("a socket that is gone replaces the one in use")
	}
	link.rebind(current.ctx)
	if link.transport.current.Load() == current {
		t.Error("the socket is not replaced")
	}
	if link.lastPort != fresh {
		t.Errorf("port %d, was %d", link.lastPort, fresh)
	}
}

func TestRebindsAtOnce(t *testing.T) {
	link, endpoint := newDeafLink(t)
	if err := link.Start(); err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	for _, work := range []func(){
		func() { link.Rebind() },
		func() { link.RebindFresh() },
		func() { link.Suspend(); link.Start() },
		func() { endpoint.Send([]*buf.Buffer{buf.As([]byte("data"))}) },
	} {
		workers.Go(func() {
			for range 200 {
				work()
			}
		})
	}
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("they wait for each other")
	}
	if err := link.Rebind(); err != nil {
		t.Fatal(err)
	}
	if err := endpoint.Send([]*buf.Buffer{buf.As([]byte("data"))}); err != nil {
		t.Error(err)
	}
}
