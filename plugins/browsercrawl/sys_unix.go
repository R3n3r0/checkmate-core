//go:build unix

package main

import "syscall"

// attributiProcesso mette Chromium in un gruppo di processi suo: alla
// chiusura si termina il gruppo intero, renderer compresi.
func attributiProcesso() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

func uccidiGruppo(pid int) {
	if pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
}

// limiteMemoriaMB e' RLIMIT_DATA del plugin in MiB (PLUGIN_MEMORY_MB), che
// Chromium eredita; falso se non c'e' limite.
func limiteMemoriaMB() (int, bool) {
	var r syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_DATA, &r); err != nil || r.Cur == ^uint64(0) || r.Cur >= 1<<50 {
		return 0, false
	}
	return int(r.Cur >> 20), true
}
