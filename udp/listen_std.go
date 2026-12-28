//go:build !windows

package udp

import "syscall"

const (
	errFamilyUnsupported = syscall.EAFNOSUPPORT
	errPortInUse         = syscall.EADDRINUSE
	errPortForbidden     = syscall.EACCES
)

var listenSocket = listenStdSocket
