//go:build darwin && cgo

package sysqos

/*
#include <pthread.h>
#include <pthread/qos.h>

static void df_darwin_set_user_interactive(void) {
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
}
*/
import "C"
import "runtime/debug"

const defaultSoftMemoryLimitMiB = 128 << 20 // 128 MiB soft heap cap

// ProtectProcess sets a bounded Go soft memory limit and hints macOS that this
// thread performs user-interactive input work (no root privileges required).
func ProtectProcess() {
	debug.SetMemoryLimit(defaultSoftMemoryLimitMiB)
	C.df_darwin_set_user_interactive()
}

// BoostHookThread marks the calling OS thread (CGEventTap) as
// QOS_CLASS_USER_INTERACTIVE so macOS schedules it on performance cores ahead of
// background workloads. Caller must invoke runtime.LockOSThread() first.
func BoostHookThread() {
	C.df_darwin_set_user_interactive()
}

// BoostInputThread marks the calling OS thread (controlWriterLoop) as
// QOS_CLASS_USER_INTERACTIVE for low-jitter input dispatch under CPU spikes.
// Caller must invoke runtime.LockOSThread() first.
func BoostInputThread() {
	C.df_darwin_set_user_interactive()
}
