//go:build linux

package pluginhost

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// dropPrivileges passa a uid/gid e attiva no_new_privs. Il passaggio da uid 0
// a un uid diverso svuota le capability effettive e permesse; no_new_privs
// impedisce che un exec successivo (setuid o file capability) le riacquisti.
// Dalla 1.16 Go applica setuid/setgid a tutti i thread del processo.
//
// Con caps il plugin tiene solo quelle: PR_SET_KEEPCAPS conserva il
// permitted del thread attraverso setuid, capset lo riduce alle concesse, e
// l'ambient le porta oltre la exec del plugin, che non ha file capability.
// Il thread è quello bloccato da init, lo stesso che fa la exec.
func dropPrivileges(uid, gid int, caps []uint) error {
	if len(caps) > 0 && uid != 0 {
		if err := unix.Prctl(unix.PR_SET_KEEPCAPS, 1, 0, 0, 0); err != nil {
			return fmt.Errorf("keepcaps: %w", err)
		}
	}
	if uid != 0 || gid != 0 {
		if err := syscall.Setgroups([]int{}); err != nil {
			return fmt.Errorf("setgroups: %w", err)
		}
		if err := syscall.Setgid(gid); err != nil {
			return fmt.Errorf("setgid %d: %w", gid, err)
		}
		if err := syscall.Setuid(uid); err != nil {
			return fmt.Errorf("setuid %d: %w", uid, err)
		}
		// Verifica: un setuid che non ha avuto effetto non deve passare inosservato.
		if syscall.Getuid() != uid || syscall.Geteuid() != uid || syscall.Getgid() != gid {
			return fmt.Errorf("privilegi non lasciati: uid=%d euid=%d gid=%d", syscall.Getuid(), syscall.Geteuid(), syscall.Getgid())
		}
	}
	if len(caps) > 0 {
		if err := alzaCapabilities(caps); err != nil {
			return err
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	return nil
}

// setParentDeathSignal chiede al kernel di mandare SIGKILL al processo
// corrente quando il padre (l'host) termina. Sopravvive alla exec del plugin.
func setParentDeathSignal() error {
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(syscall.SIGKILL), 0, 0, 0); err != nil {
		return fmt.Errorf("pdeathsig: %w", err)
	}
	return nil
}
