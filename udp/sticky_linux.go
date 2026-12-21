//go:build linux && !android

package udp

import (
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"unsafe"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

const (
	stickyControlSize = 64
	maxSegments       = 64
	maxSegmentedSize  = 65507
)

type packetInfo struct {
	address netip.Addr
	index   uint32
}

type mmsghdr struct {
	header unix.Msghdr
	length uint32
}

type stickyConn struct {
	rawConn syscall.RawConn
	is6     bool
	options N.ReadWaitOptions

	readFunc func(fd uintptr) bool
	readN    int
	readErr  error
	buffers  []*buf.Buffer
	names    []unix.RawSockaddrAny
	iovecs   []unix.Iovec
	controls [][stickyControlSize]byte
	messages []mmsghdr
	packets  []*buf.Buffer
	sources  []M.Socksaddr
	locals   []packetInfo

	writeAccess    sync.Mutex
	writeFunc      func(fd uintptr) bool
	segmentOff     bool
	name           unix.RawSockaddrAny
	nameLen        uint32
	local          packetInfo
	pending        []*buf.Buffer
	writeIovecs    []unix.Iovec
	writeControls  [][stickyControlSize]byte
	writeMessages  []mmsghdr
	writeFirst     []int
	unsent         []mmsghdr
	writeErr       syscall.Errno
	messageTooLong bool
}

func newStickyConn(conn syscall.Conn, is6 bool, options N.ReadWaitOptions) (*stickyConn, error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	err = control.Raw(rawConn, func(fd uintptr) error {
		if is6 {
			return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
		}
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
	})
	if err != nil {
		return nil, E.Cause(err, "enable packet info")
	}
	c := &stickyConn{
		rawConn:  rawConn,
		is6:      is6,
		options:  options,
		buffers:  make([]*buf.Buffer, options.BatchSize),
		names:    make([]unix.RawSockaddrAny, options.BatchSize),
		iovecs:   make([]unix.Iovec, options.BatchSize),
		controls: make([][stickyControlSize]byte, options.BatchSize),
		messages: make([]mmsghdr, options.BatchSize),
		packets:  make([]*buf.Buffer, options.BatchSize),
		sources:  make([]M.Socksaddr, options.BatchSize),
		locals:   make([]packetInfo, options.BatchSize),
	}
	c.readFunc = c.read
	c.writeFunc = c.write
	return c, nil
}

func (c *stickyConn) read(fd uintptr) bool {
	for i := range c.messages {
		buffer := c.buffers[i]
		if buffer == nil {
			buffer = c.options.NewPacketBuffer()
			c.buffers[i] = buffer
		}
		c.iovecs[i] = buffer.Iovec(buffer.FreeLen())
		c.messages[i] = mmsghdr{}
		header := &c.messages[i].header
		header.Name = (*byte)(unsafe.Pointer(&c.names[i]))
		header.Namelen = unix.SizeofSockaddrAny
		header.Iov = &c.iovecs[i]
		header.SetIovlen(1)
		header.Control = &c.controls[i][0]
		header.SetControllen(stickyControlSize)
	}
	for {
		n, errno := mmsg(unix.SYS_RECVMMSG, fd, c.messages)
		switch errno {
		case 0:
			c.readN, c.readErr = n, nil
		case syscall.EINTR:
			continue
		case syscall.EAGAIN:
			return false
		default:
			c.readN, c.readErr = 0, os.NewSyscallError("recvmmsg", errno)
		}
		return true
	}
}

func (c *stickyConn) readPackets() ([]*buf.Buffer, []M.Socksaddr, []packetInfo, error) {
	err := c.rawConn.Read(c.readFunc)
	if err == nil {
		err = c.readErr
	}
	if err == nil && c.readN == 0 {
		err = io.EOF
	}
	if err != nil {
		buf.ReleaseMulti(c.buffers)
		clear(c.buffers)
		return nil, nil, nil, err
	}
	for i := range c.readN {
		buffer := c.buffers[i]
		c.buffers[i] = nil
		message := &c.messages[i]
		buffer.Truncate(int(message.length))
		c.options.PostReturn(buffer)
		c.packets[i] = buffer
		c.sources[i] = M.SocksaddrFromRawSockaddrAny(&c.names[i])
		c.locals[i] = parsePacketInfo(c.controls[i][:message.header.Controllen])
	}
	return c.packets[:c.readN], c.sources[:c.readN], c.locals[:c.readN], nil
}

func parsePacketInfo(control []byte) packetInfo {
	for len(control) >= unix.SizeofCmsghdr {
		header, data, remaining, err := unix.ParseOneSocketControlMessage(control)
		if err != nil {
			break
		}
		switch {
		case header.Level == unix.IPPROTO_IP && header.Type == unix.IP_PKTINFO && len(data) >= unix.SizeofInet4Pktinfo:
			info := (*unix.Inet4Pktinfo)(unsafe.Pointer(&data[0]))
			return packetInfo{address: netip.AddrFrom4(info.Spec_dst), index: uint32(info.Ifindex)}
		case header.Level == unix.IPPROTO_IPV6 && header.Type == unix.IPV6_PKTINFO && len(data) >= unix.SizeofInet6Pktinfo:
			info := (*unix.Inet6Pktinfo)(unsafe.Pointer(&data[0]))
			return packetInfo{address: netip.AddrFrom16(info.Addr), index: info.Ifindex}
		}
		control = remaining
	}
	return packetInfo{}
}

func (c *stickyConn) writePackets(packets []*buf.Buffer, destination M.Socksaddr, local packetInfo) error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	defer buf.ReleaseMulti(packets)
	c.nameLen = M.AddrPortToRawSockaddrAny(&c.name, destination.AddrPort(), c.is6)
	c.local = local
	c.pending = packets
	c.prepare(0, !c.segmentOff)
	c.writeErr, c.messageTooLong = 0, false
	err := c.rawConn.Write(c.writeFunc)
	c.pending = nil
	clear(c.writeIovecs)
	clear(c.writeMessages)
	if c.writeErr != 0 {
		err = os.NewSyscallError("sendmmsg", c.writeErr)
	} else if err == nil && c.messageTooLong {
		err = os.NewSyscallError("sendmmsg", syscall.EMSGSIZE)
	}
	return err
}

func (c *stickyConn) prepare(start int, segment bool) {
	packets := c.pending[start:]
	c.writeIovecs = growSlice(c.writeIovecs, len(packets))
	c.writeControls = growSlice(c.writeControls, len(packets))
	c.writeMessages = c.writeMessages[:0]
	c.writeFirst = c.writeFirst[:0]
	for first := 0; first < len(packets); {
		size := packets[first].Len()
		end := first + 1
		if segment {
			total := size
			for end < len(packets) && end-first < maxSegments {
				next := packets[end].Len()
				if next == 0 || next > size || total+next > maxSegmentedSize {
					break
				}
				total += next
				end++
				if next < size {
					break
				}
			}
		}
		for i := first; i < end; i++ {
			c.writeIovecs[i] = packets[i].Iovec(packets[i].Len())
		}
		var message mmsghdr
		message.header.Name = (*byte)(unsafe.Pointer(&c.name))
		message.header.Namelen = c.nameLen
		message.header.Iov = &c.writeIovecs[first]
		message.header.SetIovlen(end - first)
		controlData := c.writeControls[len(c.writeMessages)][:0]
		if c.local.address.IsValid() {
			if c.is6 {
				var data []byte
				controlData, data = appendControl(controlData, unix.IPPROTO_IPV6, unix.IPV6_PKTINFO, unix.SizeofInet6Pktinfo)
				*(*unix.Inet6Pktinfo)(unsafe.Pointer(&data[0])) = unix.Inet6Pktinfo{Addr: c.local.address.As16(), Ifindex: c.local.index}
			} else {
				var data []byte
				controlData, data = appendControl(controlData, unix.IPPROTO_IP, unix.IP_PKTINFO, unix.SizeofInet4Pktinfo)
				*(*unix.Inet4Pktinfo)(unsafe.Pointer(&data[0])) = unix.Inet4Pktinfo{Ifindex: int32(c.local.index), Spec_dst: c.local.address.As4()}
			}
		}
		if end-first > 1 {
			var data []byte
			controlData, data = appendControl(controlData, unix.IPPROTO_UDP, unix.UDP_SEGMENT, 2)
			binary.NativeEndian.PutUint16(data, uint16(size))
		}
		if len(controlData) > 0 {
			message.header.Control = &controlData[0]
			message.header.SetControllen(len(controlData))
		}
		c.writeMessages = append(c.writeMessages, message)
		c.writeFirst = append(c.writeFirst, start+first)
		first = end
	}
	c.unsent = c.writeMessages
}

func appendControl(controlData []byte, level int32, controlType int32, size int) ([]byte, []byte) {
	offset := len(controlData)
	controlData = controlData[:offset+unix.CmsgSpace(size)]
	clear(controlData[offset:])
	header := (*unix.Cmsghdr)(unsafe.Pointer(&controlData[offset]))
	header.Level = level
	header.Type = controlType
	header.SetLen(unix.CmsgLen(size))
	return controlData, controlData[offset+unix.CmsgLen(0) : offset+unix.CmsgLen(size)]
}

func (c *stickyConn) write(fd uintptr) bool {
	for len(c.unsent) > 0 {
		n, errno := mmsg(unix.SYS_SENDMMSG, fd, c.unsent)
		switch errno {
		case 0:
			if n == 0 {
				c.writeErr = syscall.EIO
				return true
			}
			c.unsent = c.unsent[n:]
			continue
		case syscall.EINTR:
			continue
		case syscall.EAGAIN:
			return false
		}
		index := len(c.writeMessages) - len(c.unsent)
		first := c.writeFirst[index]
		segmented := c.unsent[0].header.Iovlen > 1
		switch {
		case errno == syscall.EMSGSIZE && segmented:
			c.prepare(first, false)
		case errno == syscall.EMSGSIZE:
			c.messageTooLong = true
			c.unsent = c.unsent[1:]
		case c.local.address.IsValid():
			c.local = packetInfo{}
			c.prepare(first, !c.segmentOff)
		case segmented && (errno == syscall.EINVAL || errno == syscall.EIO || errno == syscall.ENOPROTOOPT || errno == syscall.EOPNOTSUPP):
			c.segmentOff = true
			c.prepare(first, false)
		default:
			c.writeErr = errno
			return true
		}
	}
	return true
}

func mmsg(trap uintptr, fd uintptr, messages []mmsghdr) (int, syscall.Errno) {
	n, _, errno := unix.Syscall6(trap, fd, uintptr(unsafe.Pointer(&messages[0])), uintptr(len(messages)), 0, 0, 0)
	return int(n), errno
}

func growSlice[T any](values []T, size int) []T {
	if cap(values) < size {
		return make([]T, size)
	}
	return values[:size]
}
