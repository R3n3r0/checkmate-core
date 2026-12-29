package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// Ispeziona apre la connessione e conduce il dialogo.
func Ispeziona(ctx context.Context, o opzioni) (*Risultato, error) {
	indirizzo := net.JoinHostPort(o.Host, strconv.Itoa(o.Porta))
	s, chiudi, err := connetti(ctx, indirizzo)
	if err != nil {
		return nil, err
	}
	defer chiudi()
	ris, err := dialoga(ctx, s, o, indirizzo)
	if err != nil {
		var ne net.Error
		if ctx.Err() != nil || (errors.As(err, &ne) && ne.Timeout()) {
			return nil, fmt.Errorf("%s: tempo scaduto durante il dialogo SMTP", indirizzo)
		}
		return nil, fmt.Errorf("%s: %w", indirizzo, err)
	}
	return ris, nil
}

// connetti apre una connessione attraverso netguard, con la deadline del
// contesto anche sulle letture.
func connetti(ctx context.Context, indirizzo string) (*sessione, func(), error) {
	timeout := timeoutDefault
	if d, ok := ctx.Deadline(); ok {
		timeout = time.Until(d)
	}
	conn, err := netguard.Dialer(timeout).DialContext(ctx, "tcp", indirizzo)
	if err != nil {
		return nil, nil, fmt.Errorf("connessione a %s fallita: %w", indirizzo, err)
	}
	if d, ok := ctx.Deadline(); ok {
		conn.SetDeadline(d)
	}
	// La cancellazione del contesto deve sbloccare anche una lettura in corso.
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	return nuovaSessione(conn), func() { stop(); conn.Close() }, nil
}

// saluta legge il banner e manda EHLO (o HELO se EHLO e' rifiutato).
// Ritorna false se il server rifiuta la sessione.
func saluta(s *sessione, o opzioni, ris *Risultato) (bool, error) {
	banner, err := leggiRisposta(s.br)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return false, fmt.Errorf("il server ha chiuso la connessione senza banner")
		}
		return false, fmt.Errorf("lettura del banner: %w", err)
	}
	if ris != nil {
		ris.CodiceBanner = banner.Codice
		ris.Banner = banner.testo()
		ris.Software = Software(ris.Banner)
	}
	if banner.Codice != 220 {
		if ris != nil {
			ris.Nota = fmt.Sprintf("il server rifiuta la sessione (codice %d)", banner.Codice)
		}
		s.comando("QUIT")
		return false, nil
	}
	r, err := s.comando("EHLO " + o.Helo)
	if err != nil {
		return false, fmt.Errorf("EHLO: %w", err)
	}
	if r.Codice == 250 {
		if ris != nil {
			ris.EHLO = true
			ris.interpretaEHLO(r.Righe)
		}
		return true, nil
	}
	if r.Codice >= 500 {
		r, err = s.comando("HELO " + o.Helo)
		if err != nil {
			return false, fmt.Errorf("HELO: %w", err)
		}
		if r.Codice == 250 {
			return true, nil
		}
	}
	if ris != nil {
		ris.Nota = fmt.Sprintf("EHLO/HELO rifiutati (codice %d)", r.Codice)
	}
	s.comando("QUIT")
	return false, nil
}
