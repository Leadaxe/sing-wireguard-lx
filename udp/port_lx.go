package udp

// lx: a socket that is reopened keeps its port. A return of the network opens
// the socket and, a moment later, the update of the interface opens it again:
// the answer to an initiation sent in between must find the second socket, or
// the retry waits for 5 seconds. A connected socket is opened by a send only, so
// there the initiation is repeated instead (Device.SocketReplaced). The session
// stays where the server and the NAT know it. A path that has died needs another
// port: RebindFresh.

import (
	"cmp"
	"net"
	"time"

	M "github.com/sagernet/sing/common/metadata"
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

// sendPatience is how long a replacement waits for the sends under way.
const sendPatience = 100 * time.Millisecond

// replace opens another socket in the place of the one in use. It lets the sends
// under way finish; one that hangs ends with its socket.
func (l *Link[T]) replace(fresh bool) error {
	if previous := l.transport.current.Load(); previous != nil {
		impatience := time.AfterFunc(sendPatience, previous.close)
		l.transport.gate.Lock()
		impatience.Stop()
	} else {
		l.transport.gate.Lock()
	}
	defer l.transport.gate.Unlock()
	if fresh {
		l.lastPort = 0
		l.transport.Unbind()
		for i := range l.transport.localPorts {
			l.transport.localPorts[i].Store(0)
		}
	}
	return l.bind()
}

// settled waits for a replacement under way and returns the binding in use.
// A send asks only when it has found none, or one that has been replaced.
func (t *Transport) settled() *binding {
	t.gate.RLock()
	defer t.gate.RUnlock()
	return t.current.Load()
}

// hold keeps the socket from being replaced until release, so that a send goes
// out on the old one or on the new one. A packet that met a closed socket was
// lost without a word, and after a change of the network that is a DNS query as
// a rule: the box closes all connections, the client asks again, and a
// millisecond later the socket is reopened. False: it has been replaced, take
// the new one. Behind a detour a send may block for as long as the detour
// likes, and only the close of the socket ends it, so nothing is held there.
func (b *binding) hold() bool {
	if b.mode == modeDetour {
		return true
	}
	b.gate.RLock()
	if b.current.Load() != b {
		b.gate.RUnlock()
		return false
	}
	return true
}

func (b *binding) release() {
	if b.mode != modeDetour {
		b.gate.RUnlock()
	}
}

// RebindSameNetwork is Rebind where the interface is the one of the last socket:
// the server is expected to go on with the session (Device.SocketReplaced).
func (l *Link[T]) RebindSameNetwork() error {
	l.access.Lock()
	defer l.access.Unlock()
	if l.state == linkStopped || l.state == linkClosed {
		return nil
	}
	l.sameNetwork = true
	defer func() { l.sameNetwork = false }()
	return l.bindLocked()
}

// RebindFresh is Rebind on another port, unless the port is configured. It
// repeats no initiation: the caller has one to send. nil means that a socket is
// open: a stopped link is an error here, and one whose first bind has failed is
// started.
func (l *Link[T]) RebindFresh() error {
	l.access.Lock()
	defer l.access.Unlock()
	switch l.state {
	case linkStopped, linkClosed:
		return net.ErrClosed
	case linkPending:
		return l.bindLocked()
	}
	err := l.replace(true)
	if err != nil {
		return err
	}
	l.device.Refresh()
	return nil
}

// dialConnected opens a connected socket on the port the last one had.
func (b *binding) dialConnected(index int, destination M.Socksaddr) (*Socket, error) {
	socket, err := dialSocket(b.ctx, b.options.UDPListener, destination, uint16(b.localPorts[index].Load()), b.readOptions)
	if err != nil {
		return nil, err
	}
	b.localPorts[index].Store(uint32(socket.LocalPort()))
	return socket, nil
}
