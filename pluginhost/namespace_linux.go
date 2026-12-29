//go:build linux

package pluginhost

import "syscall"

// sandboxCloneflags mette il plugin in namespace propri, oltre al chroot.
//
// Il chroot da solo confina la vista del filesystem, ma il processo resterebbe
// nello stesso spazio di PID, IPC e hostname dell'host: potrebbe elencare e
// segnalare i processi dello scanner. Con questi namespace il plugin vede solo
// sé stesso.
//
// Non si usa CLONE_NEWUSER: richiederebbe le mappature uid/gid e renderebbe
// impossibile il chroot per un host non privilegiato. Non si usa CLONE_NEWNET
// perché i plugin di scansione devono poter raggiungere la rete: isolarla
// renderebbe inutile uno scanner.
func sandboxCloneflags(attr *syscall.SysProcAttr) {
	attr.Cloneflags |= syscall.CLONE_NEWNS | // vista dei mount separata
		syscall.CLONE_NEWPID | // non vede i processi dell'host
		syscall.CLONE_NEWIPC | // niente memoria condivisa/code di messaggi comuni
		syscall.CLONE_NEWUTS // hostname proprio
}
