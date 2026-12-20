//go:build !windows && !(darwin && cgo)

package sysqos

import "runtime/debug"

const defaultSoftMemoryLimitMiB = 128 << 20 // 128 MiB soft heap cap

func ProtectProcess() {
	debug.SetMemoryLimit(defaultSoftMemoryLimitMiB)
}

func BoostHookThread() {}

func BoostInputThread() {}
