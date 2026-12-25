package udp

// lx: a socket that is reopened keeps its port. A return of the network opens
// the socket and, a moment later, the update of the interface opens it again:
// the answer to an initiation sent in between must find the second socket, or
// the retry waits for 5 seconds. A connected socket is opened by a send only, so
// there the initiation is repeated as well (Device.RetryHandshakes). The session
// stays where the server and the NAT know it. A path that has died needs another
// port: RebindFresh.

import (
	"cmp"
	"net"

	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func (l *Link[T]) bind() error {
	port, err := l.transport.Bind(l.ctx, cmp.Or(l.port, l.lastPort))
	if err != nil && l.port == 0 && l.lastPort != 0 { // taken meanwhile
		port, err = l.transport.Bind(l.ctx, 0)
	}
	if err != nil {
		return err
	}
	l.lastPort = port
	return nil
}

// RebindFresh is Rebind on another port, unless the port is configured. It
// repeats no initiation: the caller has one to send.
func (l *Link[T]) RebindFresh() error {
	l.access.Lock()
	defer l.access.Unlock()
	if !l.running {
		return nil
	}
	l.lastPort = 0
	l.transport.Unbind()
	for i := range l.transport.localPorts {
		l.transport.localPorts[i].Store(0)
	}
	err := l.bind()
	if err != nil {
		return err
	}
	l.device.Refresh()
	return nil
}

// dialConnected opens a connected socket on the port the last one had.
func (b *binding) dialConnected(index int, destination M.Socksaddr, listenerControl control.Func) (*Socket, error) {
	var (
		conn net.Conn
		err  error
	)
	dialer := net.Dialer{Control: listenerControl}
	if port := b.localPorts[index].Load(); port != 0 {
		dialer.LocalAddr = &net.UDPAddr{Port: int(port)}
		conn, err = dialer.DialContext(b.ctx, N.NetworkUDP, destination.String())
		dialer.LocalAddr = nil
	}
	if conn == nil {
		conn, err = dialer.DialContext(b.ctx, N.NetworkUDP, destination.String())
	}
	if err != nil {
		return nil, err
	}
	b.localPorts[index].Store(uint32(M.AddrPortFromNet(conn.LocalAddr()).Port()))
	return newConnectedSocket(conn, destination, b.readOptions), nil
}
