package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// Risposta e' una risposta FTP, anche su piu' righe.
type Risposta struct {
	Codice int
	Righe  []string
}

func (r Risposta) testo() string { return tronca(strings.Join(r.Righe, " | "), maxTesto) }

type sessione struct {
	conn net.Conn
	br   *bufio.Reader
}

func (s *sessione) comando(linea string) (Risposta, error) {
	if strings.ContainsAny(linea, "\r\n") {
		return Risposta{}, fmt.Errorf("comando FTP con a capo: rifiutato")
	}
	if _, err := io.WriteString(s.conn, linea+"\r\n"); err != nil {
		return Risposta{}, fmt.Errorf("invio del comando fallito: %w", err)
	}
	return leggiRisposta(s.br)
}

// leggiRisposta legge una risposta FTP (RFC 959 §4.2): "ddd testo" su una
// riga, oppure "ddd-" seguita da righe qualsiasi fino a "ddd testo" con lo
// stesso codice.
func leggiRisposta(br *bufio.Reader) (Risposta, error) {
	var r Risposta
	prima, err := leggiRiga(br)
	if err != nil {
		return r, err
	}
	c, sep, testo, ok := codice(prima)
	if !ok {
		return r, fmt.Errorf("risposta FTP malformata")
	}
	r.Codice = c
	r.Righe = append(r.Righe, testo)
	if sep != '-' {
		return r, nil
	}
	for i := 0; i < maxRigheRisposta; i++ {
		riga, err := leggiRiga(br)
		if err != nil {
			return r, err
		}
		if c2, sep2, testo2, ok := codice(riga); ok && c2 == c && sep2 == ' ' {
			r.Righe = append(r.Righe, testo2)
			return r, nil
		}
		r.Righe = append(r.Righe, strings.TrimSpace(riga))
	}
	return r, fmt.Errorf("risposta FTP oltre %d righe", maxRigheRisposta)
}

func codice(riga string) (int, byte, string, bool) {
	if len(riga) < 3 {
		return 0, 0, "", false
	}
	c, err := strconv.Atoi(riga[:3])
	if err != nil || c < 100 || c > 599 {
		return 0, 0, "", false
	}
	if len(riga) == 3 {
		return c, ' ', "", true
	}
	if riga[3] != ' ' && riga[3] != '-' {
		return 0, 0, "", false
	}
	return c, riga[3], strings.TrimSpace(riga[4:]), true
}

func leggiRiga(r *bufio.Reader) (string, error) {
	var b strings.Builder
	for {
		c, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if c == '\n' {
			break
		}
		if b.Len() >= maxRiga {
			return "", fmt.Errorf("riga oltre %d byte", maxRiga)
		}
		b.WriteByte(c)
	}
	return pulisci(strings.TrimSuffix(b.String(), "\r")), nil
}

func pulisci(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

func connetti(ctx context.Context, indirizzo string) (net.Conn, func(), error) {
	timeout := timeoutDefault
	if d, ok := ctx.Deadline(); ok {
		timeout = time.Until(d)
	}
	conn, err := netguard.Dialer(timeout).DialContext(ctx, "tcp", indirizzo)
	if err != nil {
		return nil, nil, err
	}
	if d, ok := ctx.Deadline(); ok {
		conn.SetDeadline(d)
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	return conn, func() { stop(); conn.Close() }, nil
}

// leggiBanner legge il saluto; un 120 ("pronto fra n minuti") e' seguito dal
// saluto vero.
func leggiBanner(s *sessione) (Risposta, error) {
	for i := 0; i < 3; i++ {
		r, err := leggiRisposta(s.br)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return r, fmt.Errorf("il server ha chiuso la connessione senza banner")
			}
			return r, fmt.Errorf("lettura del banner: %w", err)
		}
		if r.Codice != 120 {
			return r, nil
		}
	}
	return Risposta{}, fmt.Errorf("il server non e' mai pronto (120 ripetuti)")
}
