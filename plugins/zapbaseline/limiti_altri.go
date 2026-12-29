//go:build !unix

package main

// Fuori da unix non ci sono rlimit da leggere: ZAP gira comunque solo nel
// rootfs Linux.
func leggiLimiti() (uint64, uint64) { return 0, 0 }
