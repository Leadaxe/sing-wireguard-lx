package udp

import "golang.org/x/sys/windows"

const (
	errFamilyUnsupported = windows.WSAEAFNOSUPPORT
	errPortInUse         = windows.WSAEADDRINUSE
	errPortForbidden     = windows.WSAEACCES
)

var listenSocket = listenStdSocket
