package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"
)

// prefisso fissa la lingua dei comandi, cosi' l'uscita si interpreta allo
// stesso modo su ogni host. env funziona con qualunque shell di login.
const prefisso = "env LC_ALL=C LANG=C "

// Esito e' l'esito di un comando.
type Esito struct {
	Uscita []byte
	// Stato e' l'exit status; -1 se il server non l'ha riportato.
	Stato int
	// Troncato: l'uscita ha superato il tetto.
	Troncato bool
}

// esecutore esegue un comando fisso. E' un'interfaccia per i test.
type esecutore interface {
	Esegui(ctx context.Context, comando string, max int) (Esito, error)
}

type sessioneSSH struct {
	client  *ssh.Client
	timeout time.Duration
}

// limitato scrive al massimo max byte e ricorda se ne sono arrivati di piu'.
type limitato struct {
	b        bytes.Buffer
	max      int
	troncato bool
}

func (l *limitato) Write(p []byte) (int, error) {
	if r := l.max - l.b.Len(); r < len(p) {
		if r > 0 {
			l.b.Write(p[:r])
		}
		l.troncato = true
		return len(p), nil
	}
	return l.b.Write(p)
}

// Esegui apre una sessione, esegue il comando con il prefisso e la chiude.
// stderr si scarta: puo' contenere percorsi e nomi, non serve all'analisi.
func (s sessioneSSH) Esegui(ctx context.Context, comando string, max int) (Esito, error) {
	sess, err := s.client.NewSession()
	if err != nil {
		return Esito{}, fmt.Errorf("sessione SSH non aperta: %v", err)
	}
	defer sess.Close()
	out := &limitato{max: max}
	sess.Stdout = out
	sess.Stderr = &limitato{max: 4 << 10}
	fatto := make(chan error, 1)
	go func() { fatto <- sess.Run(prefisso + comando) }()
	t := time.NewTimer(s.timeout)
	defer t.Stop()
	select {
	case err = <-fatto:
	case <-t.C:
		sess.Close()
		return Esito{}, fmt.Errorf("tempo scaduto dopo %s", s.timeout)
	case <-ctx.Done():
		sess.Close()
		return Esito{}, fmt.Errorf("interrotto: %w", ctx.Err())
	}
	e := Esito{Uscita: out.b.Bytes(), Stato: 0, Troncato: out.troncato}
	if err != nil {
		var ee *ssh.ExitError
		var em *ssh.ExitMissingError
		switch {
		case errors.As(err, &ee):
			e.Stato = ee.ExitStatus()
		case errors.As(err, &em):
			e.Stato = -1
		default:
			return Esito{}, fmt.Errorf("comando non eseguito: %v", err)
		}
	}
	return e, nil
}
