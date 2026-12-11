//go:build darwin

package netqos

import "syscall"

const (
	soNetServiceType = 0x1116  // macOS SO_NET_SERVICE_TYPE
	netServiceVO     = 4       // NET_SERVICE_TYPE_VO (Voice / lowest latency)
	netServiceBE     = 0       // NET_SERVICE_TYPE_BE (Best Effort)
	dscpEF           = 46 << 2 // 0xB8 (Expedited Forwarding)
)

func ControlSocketControl(network, address string, c syscall.RawConn) error {
	return c.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
		_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 64*1024)
		_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soNetServiceType, netServiceVO)
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, dscpEF)
	})
}

func DataSocketControl(network, address string, c syscall.RawConn) error {
	return c.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 512*1024)
		_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1024*1024)
		_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soNetServiceType, netServiceBE)
	})
}
