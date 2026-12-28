package udp

import (
	"context"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const selectionCheckInterval = 5 * time.Second

type selection struct {
	ctx      context.Context
	listener Listener
	selected control.Interface
	onChange func(context.Context)
	access   sync.Mutex
	checked  time.Time
}

func hasAddress(iif control.Interface, address netip.Addr) bool {
	address = address.Unmap().WithZone("")
	return common.Any(iif.Addresses, func(prefix netip.Prefix) bool {
		return prefix.Addr().Unmap().WithZone("") == address
	})
}

func (s *Socket) checkSelection(destination M.Socksaddr, failure error) {
	current := s.selection
	if current.onChange == nil || !E.IsMulti(failure, syscall.ENODEV, syscall.ENXIO, syscall.ENETDOWN, syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EADDRNOTAVAIL) {
		return
	}
	if !current.access.TryLock() {
		return
	}
	if time.Since(current.checked) < selectionCheckInterval {
		current.access.Unlock()
		return
	}
	current.checked = time.Now()
	go func() {
		defer current.access.Unlock()
		conn, selected, err := dialConn(current.ctx, current.listener, destination, 0)
		if err != nil {
			return
		}
		source := M.AddrFromNet(conn.LocalAddr())
		conn.Close()
		if selected == nil || current.ctx.Err() != nil || s.Closed() {
			return
		}
		if selected.Index != current.selected.Index || selected.Name != current.selected.Name ||
			!hasAddress(current.selected, source) && hasAddress(*selected, source) {
			current.onChange(current.ctx)
		}
	}()
}
