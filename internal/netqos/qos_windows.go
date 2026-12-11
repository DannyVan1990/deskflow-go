//go:build windows

package netqos

import "syscall"

const dscpEF = 46 << 2 // 0xB8

func ControlSocketControl(network, address string, c syscall.RawConn) error {
	return c.Control(func(fd uintptr) {
		h := syscall.Handle(fd)
		_ = syscall.SetsockoptInt(h, syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
		_ = syscall.SetsockoptInt(h, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 64*1024)
		_ = syscall.SetsockoptInt(h, syscall.IPPROTO_IP, syscall.IP_TOS, dscpEF)
	})
}

func DataSocketControl(network, address string, c syscall.RawConn) error {
	return c.Control(func(fd uintptr) {
		h := syscall.Handle(fd)
		_ = syscall.SetsockoptInt(h, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 512*1024)
		_ = syscall.SetsockoptInt(h, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1024*1024)
	})
}
