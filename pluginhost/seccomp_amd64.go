//go:build linux && amd64

package pluginhost

import "golang.org/x/sys/unix"

const (
	seccompSupported = true
	seccompArch      = unix.AUDIT_ARCH_X86_64
	// seccompSyscallBit segnala le syscall dell'ABI x32, che hanno numeri
	// propri e passerebbero accanto alla denylist.
	seccompSyscallBit = 0x40000000
)

// seccompDeniedArch sono le syscall negate che esistono solo su amd64.
var seccompDeniedArch = []uintptr{
	unix.SYS_IOPL, unix.SYS_IOPERM, unix.SYS_MODIFY_LDT, unix.SYS_USELIB,
	unix.SYS__SYSCTL, unix.SYS_CREATE_MODULE, unix.SYS_GET_KERNEL_SYMS,
	unix.SYS_QUERY_MODULE, unix.SYS_NFSSERVCTL, unix.SYS_KEXEC_FILE_LOAD,
}
