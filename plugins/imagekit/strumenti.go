package imagekit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

// --- strumenti esterni ---

// AmbienteProxy ritorna le variabili che mandano lo strumento nel proxy
// netguard dell'esecuzione, e i segreti da togliere dai messaggi: la URL e
// il token. Senza proxy (host che non lo avvia) lo strumento fa rete da se',
// con il solo controllo preventivo del registry.
func AmbienteProxy(proxy string) ([]string, []string, error) {
	if proxy == "" {
		return nil, nil, nil
	}
	if err := netguard.ValidaURLProxy(proxy); err != nil {
		return nil, nil, err
	}
	segreti := []string{proxy}
	if u, err := url.Parse(proxy); err == nil {
		if pw, ok := u.User.Password(); ok {
			segreti = append(segreti, pw)
		}
	}
	return netguard.ProxyEnv(proxy), segreti, nil
}

// NotaProxy spiega un "Forbidden" con il proxy: e' la risposta del proxy
// netguard a una destinazione rifiutata, il cui motivo sta nel log dello
// scanner.
func NotaProxy(proxy string, stderr []byte) string {
	if proxy == "" || !bytes.Contains(stderr, []byte("Forbidden")) {
		return ""
	}
	return " (probabilmente il proxy netguard ha rifiutato una destinazione: il motivo è nel log dello scanner)"
}

// ErrOutputTroppoGrande segnala che lo strumento ha prodotto troppo output.
var ErrOutputTroppoGrande = errors.New("output dello strumento oltre il limite")

// maxStderr e' quanto si tiene dello stderr: basta per l'errore.
const maxStderr = 64 << 10

// Esegui lancia nome con args nella cartella dir (vuota = quella corrente),
// con l'ambiente del plugin (gia' filtrato dall'host) piu' env, tenendo al
// massimo limite byte di stdout. Al superamento il processo viene terminato
// e si ritorna ErrOutputTroppoGrande, invece di un output troncato. Le
// credenziali vanno in env, mai in argv: in argv sarebbero visibili in /proc
// a ogni processo.
func Esegui(ctx context.Context, limite int, dir, nome string, args, env []string) ([]byte, []byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, nome, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Dir = dir
	stdout := &bufferLimitato{max: limite, alSuperamento: cancel}
	stderr := &bufferLimitato{max: maxStderr, scarta: true}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if stdout.superato {
		return nil, stderr.buf.Bytes(), fmt.Errorf("%w di %d MiB", ErrOutputTroppoGrande, limite>>20)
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
	return 0, ErrOutputTroppoGrande
}

// PrimaRigaUtile ritorna la prima riga di stderr che dice qualcosa: gli
// strumenti scrivono i log con data e livello, e l'errore e' quella con
// FATAL o ERROR (o Error: per cosign).
func PrimaRigaUtile(b []byte) string {
	righe := strings.Split(strings.TrimSpace(string(b)), "\n")
	scelta := ""
	for _, r := range righe {
		if strings.Contains(r, "FATAL") || strings.Contains(r, "ERROR") || strings.HasPrefix(strings.TrimSpace(r), "Error:") {
			scelta = r
			break
		}
	}
	if scelta == "" && len(righe) > 0 {
		scelta = righe[0]
	}
	return Tronca(scelta, 300)
}

// Oscura toglie dal testo i segreti: uno strumento non dovrebbe mai
// ripeterli, ma un errore del registry potrebbe citare cio' che ha ricevuto.
func Oscura(s string, segreti []string) string {
	for _, x := range segreti {
		if len(x) >= 4 {
			s = strings.ReplaceAll(s, x, "***")
		}
	}
	return s
}

// Tronca accorcia s a n caratteri, con i puntini.
func Tronca(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
