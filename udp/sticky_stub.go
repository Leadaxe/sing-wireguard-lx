//go:build !linux || android

package udp

import (
	"os"
	"syscall"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type packetInfo struct{}

type stickyConn struct{}

func newStickyConn(syscall.Conn, bool, N.ReadWaitOptions) (*stickyConn, error) {
	return nil, nil
}

func (c *stickyConn) readPackets() ([]*buf.Buffer, []M.Socksaddr, []packetInfo, error) {
	return nil, nil, nil, os.ErrInvalid
}

func (c *stickyConn) writePackets(packets []*buf.Buffer, _ M.Socksaddr, _ packetInfo) error {
	buf.ReleaseMulti(packets)
	return os.ErrInvalid
}
