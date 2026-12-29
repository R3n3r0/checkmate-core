package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
)

// Tetti alle risorse di una scansione. Chi scrive un workflow non deve poter
// lanciare nmap su un /8 (o su 0-255.0-255.0-255.0-255) ne' far crescere senza
// limite la memoria del plugin con l'XML di risposta.
const (
	// maxIndirizzi e' l'ampiezza massima di un bersaglio: un /16 IPv4, un /112
	// IPv6, o un range di ottetti equivalente.
	maxIndirizzi = 1 << 16
	// maxStdoutNmap e' il tetto all'XML letto da nmap. Un /16 con versioni sta
	// ampiamente sotto; oltre, la scansione va ristretta.
	maxStdoutNmap = 64 << 20
	// maxStderrNmap: di stderr serve solo la prima riga, il resto si scarta.
	maxStderrNmap = 64 << 10
)

// errOutputTroppoGrande segnala che nmap ha prodotto piu' di maxStdoutNmap.
var errOutputTroppoGrande = errors.New("output di nmap oltre il limite")

// eseguiNmap e' sostituibile nei test: il dialogo con nmap si prova a parte,
// l'interpretazione dell'XML e' la parte che si sbaglia davvero.
var eseguiNmap = func(ctx context.Context, args []string) ([]byte, []byte, error) {
	return eseguiLimitato(ctx, maxStdoutNmap, "nmap", args...)
}

// eseguiLimitato esegue il comando tenendo al massimo limite byte di stdout. Al
// superamento il processo viene terminato — lasciarlo girare con la pipe non
// piu' letta lo terrebbe bloccato fino al timeout — e si ritorna
// errOutputTroppoGrande, invece di un XML troncato che fallirebbe piu' avanti
// con un errore di parsing incomprensibile.
func eseguiLimitato(ctx context.Context, limite int, nome string, args ...string) ([]byte, []byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, nome, args...)
	stdout := &bufferLimitato{max: limite, alSuperamento: cancel}
	stderr := &bufferLimitato{max: maxStderrNmap, scarta: true}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if stdout.superato {
		return nil, stderr.buf.Bytes(), fmt.Errorf("%w di %d MiB: restringi il bersaglio o le porte", errOutputTroppoGrande, limite>>20)
	}
	return stdout.buf.Bytes(), stderr.buf.Bytes(), err
}

// bufferLimitato accumula fino a max byte. Oltre, con scarta il resto si
// ignora in silenzio; altrimenti la scrittura fallisce e alSuperamento viene
// chiamata una volta.
type bufferLimitato struct {
	buf           bytes.Buffer
	max           int
	scarta        bool
	superato      bool
	alSuperamento func()
}

func (b *bufferLimitato) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) <= b.max {
		return b.buf.Write(p)
	}
	if b.scarta {
		b.buf.Write(p[:b.max-b.buf.Len()])
		return len(p), nil
	}
	if !b.superato {
		b.superato = true
		if b.alSuperamento != nil {
			b.alSuperamento()
		}
	}
	return 0, errOutputTroppoGrande
}
