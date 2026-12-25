package wireguard

// lx: the seams sing-box-lx needs for AmneziaWG and WARP on top of the module.
// Every zero value keeps the behaviour of upstream. The obfuscation itself
// (paddings, header types, junk, header protection) lives in sing-box-lx
// around the Endpoint and the udp.Device; here is only what cannot be reached
// from the outside.

import (
	"math/rand/v2"
	"time"

	"github.com/sagernet/sing/common/buf"
)

// Range is an inclusive range a value is picked from at every use; the zero
// value means "not set".
type Range struct {
	Min, Max uint32
}

func (r Range) isSet() bool {
	return r != Range{}
}

// Pick returns a value of the range.
func (r Range) Pick() uint32 {
	if r.Max <= r.Min {
		return r.Min
	}
	return r.Min + uint32(rand.Uint64N(uint64(r.Max-r.Min)+1))
}

func seconds(value uint32) time.Duration {
	return time.Duration(value) * time.Second
}

// Timings overrides the timing constants of the protocol (AmneziaWG 3.x), in
// seconds; MaxHandshakeAttempts counts the retries of one handshake. Where a
// deadline combines several of them, the bound that keeps the protocol safe is
// taken: the widest keepalive before a peer is declared silent, the narrowest
// before a pre-emptive rekey, the upper bound of RejectAfterTime for the life
// of a key.
type Timings struct {
	RekeyAfterTime       Range
	RekeyTimeout         Range
	RejectAfterTime      Range
	KeepaliveTimeout     Range
	MaxHandshakeAttempts Range
}

func (t *Timings) rekeyAfter() time.Duration {
	if t.RekeyAfterTime.isSet() {
		return seconds(t.RekeyAfterTime.Pick())
	}
	return rekeyAfterTime
}

func (t *Timings) rejectAfter() time.Duration {
	if t.RejectAfterTime.isSet() {
		return seconds(t.RejectAfterTime.Max)
	}
	return rejectAfterTime
}

func (t *Timings) retransmit() time.Duration {
	if t.RekeyTimeout.isSet() {
		return seconds(t.RekeyTimeout.Pick())
	}
	return rekeyTimeout
}

// spacing is the least time between two initiations.
func (t *Timings) spacing() time.Duration {
	if t.RekeyTimeout.isSet() {
		return seconds(t.RekeyTimeout.Min)
	}
	return rekeyTimeout
}

func (t *Timings) keepalive() time.Duration {
	if t.KeepaliveTimeout.isSet() {
		return seconds(t.KeepaliveTimeout.Pick())
	}
	return keepaliveTimeout
}

// silence is how long sent data may stay unanswered.
func (t *Timings) silence() time.Duration {
	keepalive := keepaliveTimeout
	if t.KeepaliveTimeout.isSet() {
		keepalive = seconds(t.KeepaliveTimeout.Max)
	}
	return keepalive + t.retransmit()
}

// refreshReceiving is the age at which the initiator renews a key it only
// receives with.
func (t *Timings) refreshReceiving() time.Duration {
	reject, keepalive := rejectAfterTime, keepaliveTimeout
	if t.RejectAfterTime.isSet() {
		reject = seconds(t.RejectAfterTime.Pick())
	}
	if t.KeepaliveTimeout.isSet() {
		keepalive = seconds(t.KeepaliveTimeout.Min)
	}
	return max(0, reject-keepalive-t.spacing())
}

// giveUp reports whether a handshake that has sent attempts initiations ends:
// the limit counts the retries that expired unanswered and has to be exceeded,
// as in amneziawg-go, so limit+2 initiations go out. Without an override it ends by the clock, as upstream has it.
func (t *Timings) giveUp(limit, attempts uint32, deadline, now time.Time) bool {
	if limit != 0 {
		return attempts > limit+1
	}
	return due(deadline, now)
}

func (p *Peer[T]) persistentKeepalive() time.Duration {
	shortest, longest := p.options.PersistentKeepalive, p.options.PersistentKeepaliveMax
	if shortest == 0 || longest <= shortest {
		return shortest
	}
	return shortest + rand.N(longest-shortest+1)
}

// RequestHandshake starts a handshake and keeps the current session. The rate
// limit of initiations applies, except for the first call after a new socket
// (SocketReplaced): the last handshake was made from another address then. It
// reports whether it did something: false while an initiation waits for its
// answer or the peer is stopped.
func (p *Peer[T]) RequestHandshake() bool {
	p.access.Lock()
	defer p.access.Unlock()
	t := &p.timers
	if !p.enabled || !t.retry.IsZero() && (p.initiation != nil || !p.replaced) {
		return false
	}
	p.renewSession(time.Now())
	return true
}

// renewSession requests a handshake because the server does not take the
// session. The first one after a new socket does not wait for the spacing.
func (p *Peer[T]) renewSession(now time.Time) {
	p.requestHandshake(now)
	if p.replaced && p.initiation == nil {
		p.replaced = false
		p.initiateSoon(now, initiationGap)
	}
}

// silence is how long the data being sent may stay unanswered. A server that
// does not know the session at the new address may say nothing at all, so after
// a new socket it is short, until that has led to a handshake.
func (p *Peer[T]) silence() time.Duration {
	silence := p.device.options.Timings.silence()
	if p.replaced {
		return min(silence, silenceAfterReplace)
	}
	return silence
}

// initiateSoon moves the next initiation ahead of its time, to gap after the last.
func (p *Peer[T]) initiateSoon(now time.Time, gap time.Duration) {
	soon := now
	if earliest := p.lastInitiated.Add(gap); earliest.After(now) {
		soon = earliest
	}
	if soon.Before(p.timers.retry) {
		p.timers.retry = soon
		p.schedule()
	}
}

// DropSessions forgets the keys and the pending handshake of every peer, so the
// next packet starts a handshake, with no wait for the spacing of initiations.
// It is meant for a suspended device whose network has gone: a server behind a
// balancer does not know the session at the address the client comes back from,
// and the silence would last until the unanswered timer, 15 seconds.
func (d *Device[T]) DropSessions() {
	d.access.Lock()
	defer d.access.Unlock()
	for _, peer := range d.network.Load().order {
		peer.access.Lock()
		peer.dropKeys()
		peer.lastInitiated = time.Time{}
		peer.access.Unlock()
	}
}

// initiationGap is the least time between two initiations where the limit of the
// protocol does not hold. A responder drops one that comes within 20 ms of the
// last, and the timestamps of WireGuard count in steps of 17 ms.
const initiationGap = 100 * time.Millisecond

// answerTime is how long an initiation may wait for its answer once its socket
// has been replaced by one that would get it.
const answerTime = 300 * time.Millisecond

// silenceAfterReplace takes the place of the 15 seconds of the protocol once
// after every new socket.
const silenceAfterReplace = time.Second

// SocketReplaced tells the peers that they send from another socket.
// answersLost: what was on its way to the old one is lost, so an initiation that
// waits for its answer is repeated at once. Otherwise the answer is given its
// time first: the initiation itself may have been lost. One that was still
// resolving the peer when its socket closed fails with net.ErrClosed, which is
// not logged, and would be repeated only after 5 seconds. Many calls in a row
// make one repetition, and the handshake gives up when it would have without them.
func (d *Device[T]) SocketReplaced(answersLost bool) {
	d.access.Lock()
	defer d.access.Unlock()
	now := time.Now()
	for _, peer := range d.network.Load().order {
		peer.access.Lock()
		if peer.enabled {
			peer.replaced = true
			if peer.initiation != nil {
				gap := answerTime
				if answersLost {
					gap = initiationGap
				}
				peer.initiateSoon(now, gap)
			}
		}
		peer.access.Unlock()
	}
}

// HasIndex reports whether index is a live receiver index of this device.
func (d *Device[T]) HasIndex(index uint32) bool {
	return d.receiver(index) != nil
}

// ResponseSender is an Endpoint that wants to tell a handshake response from
// data: their type words may be any with HandshakeType.
type ResponseSender interface {
	SendResponse(packet *buf.Buffer) error
}

func sendResponse(endpoint Endpoint, packet *buf.Buffer) error {
	if sender, isSender := endpoint.(ResponseSender); isSender {
		return sender.SendResponse(packet)
	}
	return endpoint.Send([]*buf.Buffer{packet})
}

func (p *Peer[T]) newKeepalive() *buf.Buffer {
	packet := p.device.NewPacket(0)
	if prepare := p.device.options.PrepareKeepalive; prepare != nil {
		prepare(p, packet)
	}
	return packet
}
