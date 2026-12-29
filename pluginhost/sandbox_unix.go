//go:build unix

package pluginhost

import (
	"os/exec"
	"syscall"
)

// sandboxSysProcAttr costruisce gli attributi di processo del plugin.
//
// Senza rootfs si applica il solo isolamento di process group, che permette di
// terminare l'intero albero (plugin più eventuali processi figli) con un segnale
// solo, evitando processi orfani.
//
// Con un rootfs l'isolamento diventa reale: il processo viene messo in chroot
// sul rootfs del plugin, così le sue dipendenze di sistema stanno lì dentro e il
// filesystem dell'host non è nemmeno raggiungibile. I namespace aggiuntivi
// (mount/PID/IPC/UTS) li aggiunge sandboxCloneflags, che è specifico di Linux.
//
// Dopo il chroot il processo passa a limits.UID/GID: un plugin che resta root
// dentro un chroot ne esce con poco.
func sandboxSysProcAttr(limits Limits) *syscall.SysProcAttr {
	attr := &syscall.SysProcAttr{Setpgid: true}
	if limits.RootDir != "" {
		attr.Chroot = limits.RootDir
		if limits.UID != 0 || limits.GID != 0 {
			attr.Credential = &syscall.Credential{Uid: uint32(limits.UID), Gid: uint32(limits.GID), Groups: []uint32{}}
		}
		sandboxCloneflags(attr)
	}
	return attr
}

// killProcessTree termina il process group del subprocess (PID negativo = group).
func killProcessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pgid := cmd.Process.Pid
	// -pgid invia il segnale a tutto il process group.
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	_ = cmd.Process.Kill()
}

// oNoFollow fa fallire l'apertura se l'ultimo componente del percorso è un
// link simbolico: copyExecutable scrive dentro un rootfs che il plugin può aver
// modificato, e non deve finire a scrivere fuori seguendo un link.
const oNoFollow = syscall.O_NOFOLLOW
