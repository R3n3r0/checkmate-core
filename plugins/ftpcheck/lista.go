package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// cartellaDa estrae il percorso da `257 "/pub" is the current directory`.
func cartellaDa(testo string) string {
	i := strings.IndexByte(testo, '"')
	if i < 0 {
		return tronca(testo, 200)
	}
	j := strings.LastIndexByte(testo, '"')
	if j <= i {
		return tronca(testo[i+1:], 200)
	}
	return tronca(strings.ReplaceAll(testo[i+1:j], `""`, `"`), 200)
}

// elencaRadice apre la connessione dati in modo passivo e legge il LIST per al
// massimo maxVoci righe o maxByteLista byte, poi chiude.
func elencaRadice(ctx context.Context, s *sessione) ([]string, bool, error) {
	ip, _, err := net.SplitHostPort(s.conn.RemoteAddr().String())
	if err != nil {
		return nil, false, err
	}
	porta := 0
	r, err := s.comando("EPSV")
	if err != nil {
		return nil, false, fmt.Errorf("EPSV: %w", err)
	}
	if r.Codice == 229 {
		if m := epsv.FindStringSubmatch(r.testo()); m != nil && m[1] == m[2] && m[2] == m[3] && m[3] == m[5] {
			porta, _ = strconv.Atoi(m[4])
		}
	}
	if porta == 0 {
		r, err = s.comando("PASV")
		if err != nil {
			return nil, false, fmt.Errorf("PASV: %w", err)
		}
		if r.Codice != 227 {
			return nil, false, fmt.Errorf("modalita' passiva rifiutata (codice %d)", r.Codice)
		}
		m := pasv.FindStringSubmatch(r.testo())
		if m == nil {
			return nil, false, fmt.Errorf("risposta PASV non interpretabile")
		}
		// L'indirizzo di PASV si ignora: conta solo la porta.
		p1, _ := strconv.Atoi(m[5])
		p2, _ := strconv.Atoi(m[6])
		if p1 > 255 || p2 > 255 {
			return nil, false, fmt.Errorf("risposta PASV non interpretabile")
		}
		porta = p1*256 + p2
	}
	if porta < 1 || porta > 65535 {
		return nil, false, fmt.Errorf("porta dati non valida")
	}
	dati, chiudi, err := connetti(ctx, net.JoinHostPort(ip, strconv.Itoa(porta)))
	if err != nil {
		return nil, false, fmt.Errorf("connessione dati fallita: %w", err)
	}
	defer chiudi()

	r, err = s.comando("LIST")
	if err != nil {
		return nil, false, fmt.Errorf("LIST: %w", err)
	}
	if r.Codice != 150 && r.Codice != 125 {
		return nil, false, fmt.Errorf("LIST rifiutato (codice %d)", r.Codice)
	}
	br := bufio.NewReader(io.LimitReader(dati, maxByteLista+1))
	voci := []string{}
	oltre := false
	letti := 0
	for {
		riga, err := br.ReadString('\n')
		letti += len(riga)
		if t := strings.TrimSpace(pulisci(riga)); t != "" {
			if len(voci) >= maxVoci {
				oltre = true
				break
			}
			voci = append(voci, tronca(t, 200))
		}
		if letti > maxByteLista {
			oltre = true
			break
		}
		if err != nil {
			break
		}
	}
	chiudi()
	// Chiusa la connessione dati, il server manda 226 (o 426 se il LIST e'
	// stato interrotto): va letto, altrimenti il QUIT riceverebbe questa
	// risposta al posto della sua. Un server che non la manda non deve
	// consumare tutto il timeout: si aspetta al massimo attesaFineLista.
	limite := time.Now().Add(attesaFineLista)
	if d, ok := ctx.Deadline(); ok && d.Before(limite) {
		limite = d
	}
	s.conn.SetReadDeadline(limite)
	leggiRisposta(s.br)
	if d, ok := ctx.Deadline(); ok {
		s.conn.SetReadDeadline(d)
	} else {
		s.conn.SetReadDeadline(time.Time{})
	}
	return voci, oltre, nil
}

// provaAuthTLS chiede AUTH TLS su una connessione dedicata e la chiude subito
// dopo la risposta: l'handshake non si fa, basta sapere se e' accettato.
func provaAuthTLS(ctx context.Context, indirizzo string) Esito {
	conn, chiudi, err := connetti(ctx, indirizzo)
	if err != nil {
		return EsitoIncerto
	}
	defer chiudi()
	s := &sessione{conn: conn, br: bufio.NewReaderSize(conn, 4096)}
	if b, err := leggiBanner(s); err != nil || b.Codice != 220 {
		return EsitoIncerto
	}
	r, err := s.comando("AUTH TLS")
	switch {
	case err != nil:
		return EsitoIncerto
	case r.Codice == 234:
		return EsitoSi
	case r.Codice >= 500:
		s.comando("QUIT")
		return EsitoNo
	default:
		s.comando("QUIT")
		return EsitoIncerto
	}
}
