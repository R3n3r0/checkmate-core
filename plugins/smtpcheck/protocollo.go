package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// sessione e' una connessione SMTP con il suo lettore.
type sessione struct {
	conn net.Conn
	br   *bufio.Reader
}

func nuovaSessione(c net.Conn) *sessione {
	return &sessione{conn: c, br: bufio.NewReaderSize(c, 4096)}
}

func (s *sessione) comando(linea string) (Risposta, error) {
	if strings.ContainsAny(linea, "\r\n") {
		return Risposta{}, fmt.Errorf("comando SMTP con a capo: rifiutato")
	}
	if _, err := io.WriteString(s.conn, linea+"\r\n"); err != nil {
		return Risposta{}, fmt.Errorf("invio del comando fallito: %w", err)
	}
	return leggiRisposta(s.br)
}

// leggiRisposta legge una risposta "ddd-testo" ... "ddd testo".
func leggiRisposta(br *bufio.Reader) (Risposta, error) {
	var r Risposta
	for i := 0; i < maxRigheRisposta; i++ {
		riga, err := leggiRiga(br)
		if err != nil {
			return r, err
		}
		if len(riga) < 3 {
			return r, fmt.Errorf("risposta SMTP malformata")
		}
		c, err := strconv.Atoi(riga[:3])
		if err != nil || c < 200 || c > 599 || (r.Codice != 0 && c != r.Codice) {
			return r, fmt.Errorf("risposta SMTP malformata")
		}
		r.Codice = c
		testo := ""
		if len(riga) > 4 {
			testo = riga[4:]
		}
		r.Righe = append(r.Righe, testo)
		if len(riga) == 3 || riga[3] == ' ' {
			return r, nil
		}
		if riga[3] != '-' {
			return r, fmt.Errorf("risposta SMTP malformata")
		}
	}
	return r, fmt.Errorf("risposta SMTP oltre %d righe", maxRigheRisposta)
}

// leggiRiga legge una riga terminata da LF di al massimo maxRiga byte,
// ripulita dai caratteri di controllo.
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

// pulisci toglie i caratteri non stampabili: il banner finisce nella UI e nei
// finding, e un server ostile potrebbe usarli per falsare cio' che si legge.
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
