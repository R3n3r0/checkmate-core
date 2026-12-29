//go:build !unix

package main

import "syscall"

func attributiProcesso() *syscall.SysProcAttr { return nil }

func uccidiGruppo(int) {}

func limiteMemoriaMB() (int, bool) { return 0, false }
