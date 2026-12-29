//go:build linux

package pluginhost

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// childExited dice se il figlio indicato è già terminato, anche se nessuno
// l'ha ancora raccolto. Serve a chiudere la finestra fra la morte del plugin
// (per esempio per RLIMIT_CPU fra una chiamata e l'altra) e il momento in cui
// la goroutine di Process.Wait se ne accorge: senza, la chiamata successiva
// verrebbe inviata a un processo morto e fallirebbe invece di riavviarlo.
//
// WNOWAIT lascia il figlio raccoglibile: non interferisce con Process.Wait.
// Va chiamata solo finché Process.Wait non ha ritornato, così il pid è ancora
// sicuramente del figlio e non può essere stato riassegnato.
func childExited(pid int) bool {
	var info unix.Siginfo
	err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil)
	if errors.Is(err, syscall.ECHILD) {
		return true // già raccolto nel frattempo
	}
	return err == nil && info.Signo == int32(syscall.SIGCHLD)
}
