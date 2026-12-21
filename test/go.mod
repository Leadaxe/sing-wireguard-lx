module github.com/sagernet/sing-wireguard/test

go 1.26.11

require (
	github.com/sagernet/sing v0.9.7-0.20261221041315-4600cb2a55be
	github.com/sagernet/sing-wireguard v0.0.0
	github.com/sagernet/wireguard-go v0.0.8-0.20261213132850-1f513125c8ed
)

require (
	github.com/gaissmai/bart v0.29.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
)

replace github.com/sagernet/sing-wireguard => ..
