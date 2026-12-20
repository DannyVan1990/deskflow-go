//go:build windows

package sysqos

import (
	"runtime/debug"
	"syscall"
)

const (
	highPriorityClass         = 0x00000080 // HIGH_PRIORITY_CLASS (safe ceiling without admin)
	threadPriorityHighest     = 2          // THREAD_PRIORITY_HIGHEST
	threadPriorityTimeCrit    = 15         // THREAD_PRIORITY_TIME_CRITICAL
	defaultSoftMemoryLimitMiB = 128 << 20  // 128 MiB soft heap cap
)

var (
	kernel32              = syscall.NewLazyDLL("kernel32.dll")
	procGetCurrentProcess = kernel32.NewProc("GetCurrentProcess")
	procSetPriorityClass  = kernel32.NewProc("SetPriorityClass")
	procGetCurrentThread  = kernel32.NewProc("GetCurrentThread")
	procSetThreadPriority = kernel32.NewProc("SetThreadPriority")
)

// ProtectProcess elevates process scheduling priority to HIGH_PRIORITY_CLASS
// and configures a bounded Go soft memory limit to keep mouse control smooth
// under sudden CPU spikes or memory pressure.
func ProtectProcess() {
	debug.SetMemoryLimit(defaultSoftMemoryLimitMiB)
	hProc, _, _ := procGetCurrentProcess.Call()
	if hProc != 0 {
		_, _, _ = procSetPriorityClass.Call(hProc, highPriorityClass)
	}
}

// BoostHookThread raises the calling OS thread (WH_MOUSE_LL / WH_KEYBOARD_LL)
// to THREAD_PRIORITY_TIME_CRITICAL so Windows won't drop events during CPU spikes.
// Caller must invoke runtime.LockOSThread() first.
func BoostHookThread() {
	hThread, _, _ := procGetCurrentThread.Call()
	if hThread != 0 {
		_, _, _ = procSetThreadPriority.Call(hThread, threadPriorityTimeCrit)
	}
}

// BoostInputThread raises the calling OS thread (controlWriterLoop) to
// THREAD_PRIORITY_HIGHEST so mouse/key packets are sent promptly under CPU load.
// Caller must invoke runtime.LockOSThread() first.
func BoostInputThread() {
	hThread, _, _ := procGetCurrentThread.Call()
	if hThread != 0 {
		_, _, _ = procSetThreadPriority.Call(hThread, threadPriorityHighest)
	}
}
