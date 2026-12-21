package udp

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type Socket struct {
	conn            N.PacketConn
	reader          N.PacketBatchReadWaiter
	connectedReader N.ConnectedPacketBatchReadWaiter
	readOptions     N.ReadWaitOptions
	packet          [1]*buf.Buffer
	sources         []M.Socksaddr
	writer          N.PacketBatchWriter
	localPort       uint16
	batch           packetBatch

	remote          M.Socksaddr
	connectedWriter N.ConnectedPacketBatchWriter
	frontHeadroom   int
	rearHeadroom    int

	sticky *stickyConn
}

func ListenPair(ctx context.Context, listenPacket func(context.Context, string, netip.AddrPort) (net.PacketConn, error), port uint16, options N.ReadWaitOptions, allowPartial bool) ([2]*Socket, error) {
	var pair [2]*Socket
	for attempt := 0; ; attempt++ {
		sharedPort := port
		conn4, err4 := listenPacket(ctx, "udp4", netip.AddrPortFrom(netip.IPv4Unspecified(), port))
		if err4 == nil {
			sharedPort = M.AddrPortFromNet(conn4.LocalAddr()).Port()
		} else if !allowPartial && !E.IsMulti(err4, syscall.EAFNOSUPPORT) {
			return pair, E.Cause(err4, "listen UDP4")
		}
		conn6, err6 := listenPacket(ctx, "udp6", netip.AddrPortFrom(netip.IPv6Unspecified(), sharedPort))
		if err6 != nil {
			if err4 != nil {
				return pair, E.Errors(E.Cause(err4, "listen UDP4"), E.Cause(err6, "listen UDP6"))
			}
			if port == 0 && attempt < 100 && E.IsMulti(err6, syscall.EADDRINUSE) {
				conn4.Close()
				continue
			}
			if !allowPartial && !E.IsMulti(err6, syscall.EAFNOSUPPORT) {
				conn4.Close()
				return pair, E.Cause(err6, "listen UDP6")
			}
		}
		if err4 == nil {
			pair[0] = newSocket(conn4, options)
		}
		if err6 == nil {
			pair[1] = newSocket(conn6, options)
		}
		return pair, nil
	}
}

func newConnectedSocket(conn net.Conn, destination M.Socksaddr, options N.ReadWaitOptions) *Socket {
	packetConn := bufio.NewUnbindPacketConn(conn)
	socket := &Socket{
		conn:            packetConn,
		remote:          destination,
		connectedWriter: bufio.NewConnectedPacketBatchWriter(packetConn),
	}
	options.ReadOverhead = N.CalculateReaderOverhead(packetConn)
	options.BatchSize = bufio.DefaultPacketReadBatchSize
	socket.readOptions = options
	if reader, created := bufio.CreateConnectedPacketBatchReadWaiter(packetConn); created {
		reader.InitializeReadWaiter(options)
		socket.connectedReader = reader
	}
	return socket
}

func NewDetourSocket(conn net.PacketConn, options N.ReadWaitOptions) *Socket {
	socket := newSocket(conn, options)
	socket.localPort = 0
	socket.frontHeadroom = N.CalculateFrontHeadroom(socket.conn)
	socket.rearHeadroom = N.CalculateRearHeadroom(socket.conn)
	return socket
}

func newSocket(conn net.PacketConn, options N.ReadWaitOptions) *Socket {
	packetConn := bufio.NewPacketConn(conn)
	socket := &Socket{
		conn:      packetConn,
		writer:    bufio.NewPacketBatchWriter(packetConn),
		localPort: M.AddrPortFromNet(conn.LocalAddr()).Port(),
	}
	options.ReadOverhead = N.CalculateReaderOverhead(packetConn)
	options.BatchSize = bufio.DefaultPacketReadBatchSize
	socket.readOptions = options
	if reader, created := bufio.CreatePacketBatchReadWaiter(packetConn); created {
		reader.InitializeReadWaiter(options)
		socket.reader = reader
	}
	return socket
}

func (s *Socket) enableSticky(is6 bool) error {
	conn, isSyscallConn := s.conn.(syscall.Conn)
	if !isSyscallConn {
		return nil
	}
	sticky, err := newStickyConn(conn, is6, s.readOptions)
	if err != nil {
		return err
	}
	s.sticky = sticky
	return nil
}

func (s *Socket) ReadPackets() ([]*buf.Buffer, []M.Socksaddr, error) {
	packets, sources, _, err := s.readPackets()
	return packets, sources, err
}

func (s *Socket) readPackets() ([]*buf.Buffer, []M.Socksaddr, []packetInfo, error) {
	if s.sticky != nil {
		return s.sticky.readPackets()
	}
	if s.reader != nil {
		packets, sources, err := s.reader.WaitReadPackets()
		return packets, sources, nil, err
	}
	if s.connectedReader != nil {
		packets, source, err := s.connectedReader.WaitReadConnectedPackets()
		if err != nil {
			return nil, nil, nil, err
		}
		s.sources = slices.Grow(s.sources[:0], len(packets))[:len(packets)]
		for i := range s.sources {
			s.sources[i] = source
		}
		return packets, s.sources, nil, nil
	}
	buffer := s.readOptions.NewPacketBuffer()
	source, err := s.conn.ReadPacket(buffer)
	if err != nil {
		buffer.Release()
		return nil, nil, nil, err
	}
	s.readOptions.PostReturn(buffer)
	s.packet[0] = buffer
	s.sources = append(s.sources[:0], source)
	return s.packet[:], s.sources, nil, nil
}

func (s *Socket) LocalPort() uint16 {
	if s == nil {
		return 0
	}
	return s.localPort
}

func (s *Socket) Close() error {
	return s.conn.Close()
}

type packetBatch struct {
	access       sync.Mutex
	destinations []M.Socksaddr
}

func (s *Socket) WritePackets(packets []*buf.Buffer, destination M.Socksaddr) error {
	if s == nil {
		buf.ReleaseMulti(packets)
		return E.New("no UDP socket for ", destination)
	}
	return s.batch.write(s, packets, destination, packetInfo{})
}

func (b *packetBatch) write(s *Socket, packets []*buf.Buffer, destination M.Socksaddr, local packetInfo) error {
	if s.connectedWriter != nil {
		return s.connectedWriter.WriteConnectedPacketBatch(packets)
	}
	if s.sticky != nil {
		return s.sticky.writePackets(packets, destination, local)
	}
	if s.frontHeadroom != 0 || s.rearHeadroom != 0 {
		for i, packet := range packets {
			buffer := buf.NewSize(s.frontHeadroom + packet.Len() + s.rearHeadroom)
			buffer.Resize(s.frontHeadroom, 0)
			buffer.Write(packet.Bytes())
			packet.Release()
			packets[i] = buffer
		}
	}
	b.access.Lock()
	defer b.access.Unlock()
	b.destinations = slices.Grow(b.destinations[:0], len(packets))[:len(packets)]
	for i := range b.destinations {
		b.destinations[i] = destination
	}
	return s.writer.WritePacketBatch(packets, b.destinations)
}
