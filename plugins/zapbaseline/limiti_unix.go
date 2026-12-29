//go:build unix

package main

import "syscall"

// senzaLimite: RLIM_INFINITY vale ^0 su Linux e 1<<63-1 su macOS; ogni valore
// da qui in su e' "nessun limite".
const senzaLimite = 1 << 62

func leggiLimiti() (memoria uint64, cpu uint64) {
	var r syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_DATA, &r); err == nil && uint64(r.Cur) < senzaLimite {
		memoria = uint64(r.Cur)
	}
	if err := syscall.Getrlimit(syscall.RLIMIT_CPU, &r); err == nil && uint64(r.Cur) < senzaLimite {
		cpu = uint64(r.Cur)
	}
	return memoria, cpu
}
