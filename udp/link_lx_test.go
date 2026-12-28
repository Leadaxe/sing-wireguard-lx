package udp

import (
	"context"
	"crypto/rand"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// stuckConn is a detour that has died: a write ends only with the conn.
type stuckConn struct {
	net.PacketConn
	writing chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func (c *stuckConn) WriteTo([]byte, net.Addr) (int, error) {
	select {
	case c.writing <- struct{}{}:
	default:
	}
	<-c.closed
	return 0, net.ErrClosed
}

func (c *stuckConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}

func (c *stuckConn) LocalAddr() net.Addr { return &net.UDPAddr{} }

func (c *stuckConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

type stuckDialer struct {
	N.Dialer
	conn *stuckConn
}

func (d stuckDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return d.conn, nil
}

func TestSuspendWithSendUnderWay(t *testing.T) {
	var private, public [32]byte
	rand.Read(private[:])
	rand.Read(public[:])
	device, err := wireguard.NewDevice(wireguard.Options[struct{}]{Logger: logger.NOP(), PrivateKey: private, MTU: 1280, Workers: 1})
	if err != nil {
		t.Fatal(err)
	}
	conn := &stuckConn{writing: make(chan struct{}, 1), closed: make(chan struct{})}
	link := NewLink(t.Context(), device, Options{Logger: logger.NOP(), UDPDetour: stuckDialer{conn: conn}}, 0)
	prefix := netip.MustParsePrefix("fd00::2/128")
	err = device.SetPeers([]wireguard.PeerOptions{{
		PublicKey: public, AllowedIPs: []netip.Prefix{prefix}, Endpoint: link.Endpoint(M.ParseSocksaddr("192.0.2.1:1"), [3]byte{}),
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = link.Start(); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 40)
	packet[0], packet[6] = 0x60, 59
	copy(packet[24:], prefix.Addr().AsSlice())
	device.WritePackets([][]byte{packet})
	<-conn.writing
	done := make(chan struct{})
	go func() {
		link.Suspend()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("Suspend waits for a send into a dead detour")
		conn.Close()
		<-done
	}
	link.Close()
}
