//go:build linux

package pluginhost

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Il filtro seccomp toglie al plugin le chiamate di sistema che un programma di
// scansione non usa mai e che sono la via più battuta per uscire da un chroot
// o colpire il kernel: mount e namespace nuovi, ptrace, moduli e kexec, bpf,
// io_uring, keyring. È una denylist e non un'allowlist: i plugin sono binari
// arbitrari (nmap, curl, strumenti in Go) e un elenco chiuso di syscall
// ammesse li romperebbe a ogni aggiornamento della libc.
//
// Le chiamate negate falliscono con EPERM invece di uccidere il processo: uno
// strumento che prova unshare e ripiega su altro continua a funzionare. Una
// syscall di un'altra ABI (i386, x32 su amd64) uccide invece il processo,
// perché con un numero diverso aggirerebbe la denylist.
//
// Il filtro lo installa il trampolino subito prima della exec, dopo aver
// lasciato i privilegi: no_new_privs è già attivo, e il kernel lo richiede a
// chi installa un filtro senza CAP_SYS_ADMIN.

// seccompDenied sono le syscall negate su tutte le architetture supportate.
var seccompDenied = []uintptr{
	// mount e namespace: con questi si esce dal chroot o ci si rifà un root.
	unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_CHROOT,
	unix.SYS_UNSHARE, unix.SYS_SETNS,
	unix.SYS_FSOPEN, unix.SYS_FSCONFIG, unix.SYS_FSMOUNT, unix.SYS_FSPICK,
	unix.SYS_MOVE_MOUNT, unix.SYS_OPEN_TREE, unix.SYS_MOUNT_SETATTR,
	unix.SYS_OPEN_BY_HANDLE_AT, unix.SYS_NAME_TO_HANDLE_AT,
	// accesso ad altri processi.
	unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV,
	// kernel: moduli, kexec, bpf, perf, io_uring, userfaultfd, keyring.
	unix.SYS_INIT_MODULE, unix.SYS_FINIT_MODULE, unix.SYS_DELETE_MODULE,
	unix.SYS_KEXEC_LOAD,
	unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN,
	unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
	unix.SYS_USERFAULTFD,
	unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY,
	// stato globale della macchina.
	unix.SYS_REBOOT, unix.SYS_SWAPON, unix.SYS_SWAPOFF, unix.SYS_ACCT,
	unix.SYS_SETTIMEOFDAY, unix.SYS_CLOCK_SETTIME, unix.SYS_ADJTIMEX, unix.SYS_CLOCK_ADJTIME,
	unix.SYS_SETHOSTNAME, unix.SYS_SETDOMAINNAME, unix.SYS_QUOTACTL, unix.SYS_SYSLOG,
	unix.SYS_LOOKUP_DCOOKIE, unix.SYS_VHANGUP,
}

// cloneNamespaceFlags sono i flag di clone(2) che creano namespace: clone non
// si può negare (serve a creare thread e processi), ma con questi flag farebbe
// ciò che unshare fa dopo.
const cloneNamespaceFlags = unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWPID |
	unix.CLONE_NEWNET | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS | unix.CLONE_NEWCGROUP

// Offset nei campi di struct seccomp_data.
const (
	seccompDataNr   = 0
	seccompDataArch = 4
	seccompDataArg0 = 16 // parte bassa di args[0] (architetture little endian)
)

func bpfStmt(code uint16, k uint32) unix.SockFilter {
	return unix.SockFilter{Code: code, K: k}
}

func bpfJump(code uint16, k uint32, jt, jf uint8) unix.SockFilter {
	return unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
}

// seccompFilter costruisce il programma BPF.
func seccompFilter() []unix.SockFilter {
	const (
		ld     = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq    = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jset   = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
		ret    = unix.BPF_RET | unix.BPF_K
		kill   = unix.SECCOMP_RET_KILL_PROCESS
		allow  = unix.SECCOMP_RET_ALLOW
		eperm  = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
		enosys = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)
	)
	p := []unix.SockFilter{
		bpfStmt(ld, seccompDataArch),
		bpfJump(jeq, seccompArch, 1, 0),
		bpfStmt(ret, kill),
		bpfStmt(ld, seccompDataNr),
	}
	if seccompSyscallBit != 0 {
		p = append(p, bpfJump(jset, seccompSyscallBit, 0, 1), bpfStmt(ret, kill))
	}
	for _, nr := range append(append([]uintptr{}, seccompDenied...), seccompDeniedArch...) {
		p = append(p, bpfJump(jeq, uint32(nr), 0, 1), bpfStmt(ret, eperm))
	}
	// clone3 passa i flag in una struttura in memoria che il filtro non può
	// leggere: ENOSYS fa ripiegare libc e Go su clone, i cui flag si leggono.
	p = append(p, bpfJump(jeq, uint32(unix.SYS_CLONE3), 0, 1), bpfStmt(ret, enosys))
	p = append(p,
		bpfJump(jeq, uint32(unix.SYS_CLONE), 0, 3),
		bpfStmt(ld, seccompDataArg0),
		bpfJump(jset, cloneNamespaceFlags, 0, 1),
		bpfStmt(ret, eperm),
		bpfStmt(ret, allow),
	)
	return p
}

// installSeccomp applica il filtro a tutti i thread del processo corrente; lo
// erediterà il plugin alla exec.
func installSeccomp() error {
	if !seccompSupported {
		return fmt.Errorf("seccomp non supportato su questa architettura: disattivalo con PLUGIN_SECCOMP=0")
	}
	filter := seccompFilter()
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	_, _, errno := syscall.RawSyscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	return nil
}
