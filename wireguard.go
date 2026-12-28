package wireguard

import (
	"io"
	"net/netip"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

const (
	HeaderSize = 16
	Tailroom   = 16 + 15
)

type Endpoint interface {
	Send(packets []*buf.Buffer) error
	SendInitiation(packet *buf.Buffer) error
	Authenticated(source Source)
}

type Source interface {
	Identity() []byte
	Reply(packet *buf.Buffer) error
}

type Datagram struct {
	Source Source
	Buffer *buf.Buffer
	// WireType is the type word a handshake message arrived with when the
	// receiver has replaced it by the standard one: the MACs cover the word of
	// the wire. Zero: the word was not replaced. lx: AmneziaWG.
	WireType uint32
}

type Verdict uint8

const (
	Send Verdict = iota
	Unmatched
	Drop
)

type Options[T any] struct {
	Logger        logger.Logger
	PrivateKey    [32]byte
	MTU           int
	Workers       int
	FrontHeadroom int
	RearHeadroom  int

	WriteInbound     func(peer *Peer[T], packets []*buf.Buffer) error
	PrepareOutbound  func(peer *Peer[T], packet *buf.Buffer, routed bool) Verdict
	NewOutboundQueue func(write func(packets []*buf.Buffer)) io.Closer
	NewPeer          func(peer *Peer[T]) T
	ClosePeer        func(state T)

	// lx:begin
	Timings Timings
	// HandshakeType returns the type word the message of the given standard
	// type is sent with; the MACs are taken over it.
	HandshakeType func(kind uint32) uint32
	// PrepareKeepalive may pad a keepalive, which PrepareOutbound never sees.
	PrepareKeepalive func(peer *Peer[T], packet *buf.Buffer)
	// DisableCookies turns the under-load cookie exchange off.
	DisableCookies bool
	// ShortIndices keeps the high byte of our session indices zero: the format of
	// the official WARP client has no room for it.
	ShortIndices bool
	// lx:end
}

type PeerOptions struct {
	PublicKey                  [32]byte
	PreSharedKey               [32]byte
	RequireCurrentPreSharedKey bool
	AllowedIPs                 []netip.Prefix
	Endpoint                   Endpoint
	PersistentKeepalive        time.Duration
	// PersistentKeepaliveMax, when above PersistentKeepalive, makes the two a
	// range the interval is picked from every time. lx: AmneziaWG 3.x.
	PersistentKeepaliveMax time.Duration
	Hybrid                 bool
	OnSession              func() *buf.Buffer
}
