package udp

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func TestFamilyUnavailable(t *testing.T) {
	for errno, want := range map[error]bool{
		windows.WSAEINVAL: true, windows.WSAEADDRNOTAVAIL: true, windows.WSAEAFNOSUPPORT: true,
		windows.WSAEADDRINUSE: false, windows.WSAEACCES: false,
	} {
		if got := familyUnavailable(os.NewSyscallError("bind", errno)); got != want {
			t.Errorf("%v: %v", errno, got)
		}
	}
}
