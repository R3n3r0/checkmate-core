package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// --- processo ---

// eseguiZAP e' sostituibile nei test.
var eseguiZAP = func(ctx context.Context, r esecuzione) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, "java", r.args...)
	cmd.Env = r.env
	cmd.Dir = r.lavoro
	cmd.WaitDelay = 10 * time.Second
	stdout := &bufferLimitato{max: maxStdoutZAP}
	stderr := &bufferLimitato{max: maxStderrZAP}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := cmd.Run()
	return stdout.buf.Bytes(), stderr.buf.Bytes(), err
}

// codiceUscita: 0 piano completato, 1 errori, 2 avvisi del piano; -1 se il
// processo non e' partito o e' stato ucciso.
func codiceUscita(err error) int {
	if err == nil {
		return 0
	}
	// *exec.ExitError ha ExitCode; l'interfaccia lascia ai test un errore finto.
	var ee interface{ ExitCode() int }
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// bufferLimitato tiene le ultime max byte: dell'output di ZAP serve la coda,
// dove stanno l'esito del piano e l'eventuale errore.
type bufferLimitato struct {
	buf bytes.Buffer
	max int
}

func (b *bufferLimitato) Write(p []byte) (int, error) {
	b.buf.Write(p)
	if b.buf.Len() > b.max {
		resto := b.buf.Bytes()[b.buf.Len()-b.max/2:]
		b.buf.Reset()
		b.buf.Write(resto)
	}
	return len(p), nil
}

// oscura toglie dall'output i segreti dell'esecuzione.
func oscura(b []byte, segreti []string) []byte {
	for _, s := range segreti {
		if s != "" {
			b = bytes.ReplaceAll(b, []byte(s), []byte("***"))
		}
	}
	return b
}

var ansi = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// rigaDiErrore riconosce le righe di errore di ZAP e di Java, comprese
// quelle come "Failed to start ZAP" che non contengono "error".
func rigaDiErrore(l string) bool {
	m := strings.ToLower(l)
	return strings.Contains(m, "error") || strings.Contains(m, "fail") || strings.Contains(l, "Exception")
}

// ultimaRigaUtile e' l'ultima riga di errore di stderr o di stdout; se non ce
// ne sono, l'ultima di stderr e poi quella di stdout: e' li' che ZAP dice
// perche' si e' fermato.
func ultimaRigaUtile(stdout, stderr []byte) string {
	scegli := func(b []byte, soloErrori bool) string {
		var ultima string
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			l := strings.TrimSpace(ansi.ReplaceAllString(sc.Text(), ""))
			if l == "" {
				continue
			}
			if soloErrori && !rigaDiErrore(l) {
				continue
			}
			ultima = l
		}
		return ultima
	}
	l := scegli(stderr, true)
	if l == "" {
		l = scegli(stdout, true)
	}
	if l == "" {
		l = scegli(stderr, false)
	}
	if l == "" {
		l = scegli(stdout, false)
	}
	if l == "" {
		return "nessun messaggio"
	}
	if r := []rune(l); len(r) > 300 {
		l = string(r[:300]) + "…"
	}
	return l
}
