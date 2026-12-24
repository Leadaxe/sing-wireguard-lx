//go:build !windows

package udp

import (
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"
)

// familyUnavailable reports an error of a listen that means the host does not
// have this address family; the other one is enough then. lx
func familyUnavailable(err error) bool {
	return E.IsMulti(err, syscall.EAFNOSUPPORT)
}
