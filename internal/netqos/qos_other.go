//go:build !darwin && !windows

package netqos

import "syscall"

func ControlSocketControl(network, address string, c syscall.RawConn) error {
	return nil
}

func DataSocketControl(network, address string, c syscall.RawConn) error {
	return nil
}
