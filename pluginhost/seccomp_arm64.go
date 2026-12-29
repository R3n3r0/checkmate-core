//go:build linux && arm64

package pluginhost

import "golang.org/x/sys/unix"

const (
	seccompSupported  = true
	seccompArch       = unix.AUDIT_ARCH_AARCH64
	seccompSyscallBit = 0
)

// seccompDeniedArch sono le syscall negate che esistono solo su arm64.
var seccompDeniedArch = []uintptr{unix.SYS_NFSSERVCTL, unix.SYS_KEXEC_FILE_LOAD}
