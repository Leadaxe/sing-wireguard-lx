package udp

import (
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/windows"
)

// familyUnavailable reports an error of a listen that means the host does not
// have this address family; the other one is enough then. With "Internet
// Protocol Version 6" unchecked on the adapter the option that binds the socket
// to it answers WSAEINVAL, or the bind WSAEADDRNOTAVAIL. A busy port is not
// among them. lx
func familyUnavailable(err error) bool {
	return E.IsMulti(err, syscall.EAFNOSUPPORT, windows.WSAEAFNOSUPPORT, windows.WSAEINVAL, windows.WSAEADDRNOTAVAIL)
}
