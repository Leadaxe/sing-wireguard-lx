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
// limit of initiations applies. It reports whether a handshake was started:
// false while one is running or the peer is stopped.
func (p *Peer[T]) RequestHandshake() bool {
	p.access.Lock()
	defer p.access.Unlock()
	if !p.enabled || !p.timers.retry.IsZero() {
		return false
	}
	now := time.Now()
	p.requestHandshake(now)
	p.renewReplaced(now)
	return true
}

// renewReplaced starts a handshake along with the first data on a new socket
// (SocketReplaced) and keeps the session, which goes on where the server knows
// it at the new address. Where it does not, the server may refuse it or say
// nothing at all, and the data tells that only after 15 seconds. The spacing of
// initiations does not hold here, but a second lies between two of them.
func (p *Peer[T]) renewReplaced(now time.Time) {
	if !p.replaced || p.initiation != nil {
		return
	}
	p.replaced, p.patient = false, false
	p.requestHandshake(now)
	p.initiateSoon(now, answerTime)
}

// awaitAnswer sets the moment at which the data being sent counts as unanswered.
// On a new socket in the same network that is a second away, not 15.
func (p *Peer[T]) awaitAnswer(now time.Time) {
	silence := p.device.options.Timings.silence()
	if p.patient {
		silence = min(silence, answerTime)
	}
	deadline := now.Add(silence)
	if p.timers.unanswered.IsZero() || deadline.Before(p.timers.unanswered) {
		p.timers.unanswered = deadline
	}
}

// settleReplaced takes the mark of a new socket off a peer that is stopped: the
// socket is closed, and the next one is opened in the network it knows. Where no
// data has asked the server about the session in this network yet, the session
// goes with the mark, or the wake would find the server silent.
func (p *Peer[T]) settleReplaced() {
	if p.replaced && !p.patient {
		p.dropKeys()
		p.lastInitiated = time.Time{}
	}
	p.replaced, p.patient = false, false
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
// has been replaced by one that would get it. It is longer than a round trip on
// purpose. A network that has just come up may hold the datagrams back and let
// them go together; the responder drops the second of two initiations, and the
// answer to the first is of no use once it has been repeated.
const answerTime = time.Second

// sameNetworkGrace is how fresh a session has to be for a new socket in the same
// network to go on with it before a handshake.
const sameNetworkGrace = 5 * time.Second

// SocketReplaced tells the peers that they send from another socket.
// answersLost: what was on its way to the old one is lost, so an initiation that
// waits for its answer is repeated at once; otherwise its answer is given
// answerTime. Many calls in a row make one repetition, and the handshake gives
// up when it would have without them.
// sameNetwork: the interface is the one of the last socket. A session made a
// moment ago is known to the server at this address, so the data is given a
// second to be answered before a handshake is made: AmneziaWG sends a burst of
// decoys and junk with each, and Android announces every change twice.
func (d *Device[T]) SocketReplaced(answersLost bool, sameNetwork bool) {
	d.access.Lock()
	defer d.access.Unlock()
	now := time.Now()
	for _, peer := range d.network.Load().order {
		peer.access.Lock()
		if peer.enabled {
			unasked := peer.replaced && !peer.patient // of the change before
			peer.replaced = true
			peer.patient = sameNetwork && !unasked && peer.initiation == nil &&
				peer.current != nil && now.Sub(peer.current.created) < sameNetworkGrace
			if peer.initiation != nil {
				gap := answerTime
				if answersLost {
					gap = initiationGap
				}
				peer.initiateSoon(now, gap)
			} else if !peer.patient && !peer.timers.unanswered.IsZero() {
				peer.renewReplaced(now) // the data is out already, and there may be no more
			}
		}
		peer.access.Unlock()
	}
}

// HastenRetries makes the next count repetitions of an initiation of every peer
// come after answerTime and not after RekeyTimeout. It is meant for a link that
// is carried by another tunnel, after a change of the network: the tunnel below
// makes its own handshake then, and what was sent into it before that is lost as
// a rule. An answer takes a round trip, and five seconds of silence follow a
// loss. The count ends with the handshake, so a rekey waits as the protocol says.
func (d *Device[T]) HastenRetries(count uint32) {
	d.access.Lock()
	defer d.access.Unlock()
	for _, peer := range d.network.Load().order {
		peer.access.Lock()
		peer.hasty = count
		peer.access.Unlock()
	}
}

// retransmitAfter is the wait for the answer to the initiation being sent.
func (p *Peer[T]) retransmitAfter() time.Duration {
	wait := p.device.options.Timings.retransmit()
	if p.hasty > 0 {
		p.hasty--
		wait = min(wait, answerTime)
	}
	return wait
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
