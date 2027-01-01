package udp

import (
	"context"
	"net"
	"sync"

	"github.com/sagernet/sing-wireguard"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

type linkState uint8

const (
	linkStopped linkState = iota
	linkPending
	linkRunning
	linkClosed
)

type Link[T any] struct {
	ctx         context.Context
	device      *wireguard.Device[T]
	transport   *Transport
	logger      logger.Logger
	port        uint16
	lastPort    uint16 // lx: the port the socket had, see bind
	access      sync.Mutex
	state       linkState
	sameNetwork bool // lx: see RebindSameNetwork
}

func NewLink[T any](ctx context.Context, device *wireguard.Device[T], options Options, port uint16) *Link[T] {
	link := &Link[T]{
		ctx:    ctx,
		device: device,
		logger: options.Logger,
		port:   port,
	}
	if options.Device == nil { // lx: the device may sit behind a layer of the caller
		options.Device = device
	}
	options.OnListenerError = link.listenerError
	options.OnSelectionChange = link.rebind
	link.transport = NewTransport(options)
	return link
}

func (l *Link[T]) Endpoint(address M.Socksaddr, reserved [3]byte) wireguard.Endpoint {
	return l.transport.Endpoint(address, reserved)
}

func (l *Link[T]) Start() error {
	l.access.Lock()
	defer l.access.Unlock()
	switch l.state {
	case linkClosed:
		return net.ErrClosed
	case linkRunning:
		return nil
	}
	l.state = linkPending
	return l.bindLocked()
}

func (l *Link[T]) Suspend() {
	l.access.Lock()
	defer l.access.Unlock()
	if l.state == linkRunning {
		l.transport.Unbind()
		l.device.Suspend()
	}
	if l.state != linkClosed {
		l.state = linkStopped
	}
}

func (l *Link[T]) Rebind() error {
	l.access.Lock()
	defer l.access.Unlock()
	if l.state == linkStopped || l.state == linkClosed {
		return nil
	}
	return l.bindLocked()
}

func (l *Link[T]) bindLocked() error {
	if l.state == linkPending {
		err := l.bind() // lx: upstream: l.transport.Bind(l.ctx, l.port)
		if err != nil {
			return err
		}
		l.device.Start()
		l.state = linkRunning
		return nil
	}
	previousPort := l.lastPort // lx
	err := l.replace(false)    // lx: upstream: l.transport.Bind(l.ctx, l.port)
	if err != nil {
		// lx: upstream suspends the device here and waits for the next Rebind. It
		// goes on: its next initiation opens the socket (RebindFresh).
		return err
	}
	l.device.Refresh()
	// lx: a listening socket on the same port gets the answers to the last one; a
	// connected socket and a detour (port 0) are opened by the next send only
	l.device.SocketReplaced(l.lastPort == 0 || l.lastPort != previousPort, l.sameNetwork)
	return nil
}

func (l *Link[T]) listenerError(ctx context.Context, err error) {
	l.logger.Error(E.Cause(err, "receive WireGuard packets"))
	go l.rebind(ctx)
}

func (l *Link[T]) rebind(ctx context.Context) {
	l.access.Lock()
	defer l.access.Unlock()
	if l.state != linkRunning || ctx.Err() != nil {
		return
	}
	err := l.bindLocked()
	if err != nil {
		l.logger.Error(E.Cause(err, "rebind WireGuard"))
	}
}

func (l *Link[T]) Close() error {
	l.access.Lock()
	defer l.access.Unlock()
	l.state = linkClosed
	return E.Errors(l.transport.Close(), l.device.Close())
}
