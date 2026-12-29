package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Esito di un controllo che puo' anche non concludersi.
type Esito string

const (
	EsitoSi       Esito = "yes"
	EsitoNo       Esito = "no"
	EsitoIncerto  Esito = "unknown"
	EsitoNonFatto Esito = ""
)

// Risultato e' cio' che il server ha dichiarato.
type Risultato struct {
	Banner       string
	CodiceBanner int
	Funzioni     []string // righe di FEAT
	FeatOK       bool
	AuthTLS      Esito
	// AuthTLSDa dice come lo si e' saputo: "feat" o "auth".
	AuthTLSDa  string
	Anonimo    Esito
	CodiceUser int
	CodicePass int
	Cartella   string
	Voci       []string
	VociOltre  bool
	ErroreList string
	Nota       string
}

// Completo: banner letto, login anonimo e AUTH TLS con esito certo.
func (r *Risultato) Completo() bool {
	return r.CodiceBanner == 220 && (r.Anonimo == EsitoSi || r.Anonimo == EsitoNo) &&
		(r.AuthTLS == EsitoSi || r.AuthTLS == EsitoNo)
}

// Ispeziona conduce il controllo.
func Ispeziona(ctx context.Context, host string, porta int, password string, elenca bool) (*Risultato, error) {
	indirizzo := net.JoinHostPort(host, strconv.Itoa(porta))
	conn, chiudi, err := connetti(ctx, indirizzo)
	if err != nil {
		return nil, fmt.Errorf("connessione a %s fallita: %w", indirizzo, err)
	}
	defer chiudi()
	ris, err := dialoga(ctx, &sessione{conn: conn, br: bufio.NewReaderSize(conn, 4096)}, password, elenca)
	if err != nil {
		var ne net.Error
		if ctx.Err() != nil || (errors.As(err, &ne) && ne.Timeout()) {
			return nil, fmt.Errorf("%s: tempo scaduto durante il dialogo FTP", indirizzo)
		}
		return nil, fmt.Errorf("%s: %w", indirizzo, err)
	}
	// FEAT non ha detto nulla su AUTH TLS: lo si chiede su una connessione
	// nuova, perche' dopo un 234 il server aspetta l'handshake e la sessione
	// in chiaro non e' piu' utilizzabile.
	if ris.CodiceBanner == 220 && ris.AuthTLS == EsitoNonFatto {
		ris.AuthTLS = provaAuthTLS(ctx, indirizzo)
		ris.AuthTLSDa = "auth"
	}
	return ris, nil
}

func dialoga(ctx context.Context, s *sessione, password string, elenca bool) (*Risultato, error) {
	ris := &Risultato{}
	b, err := leggiBanner(s)
	if err != nil {
		return nil, err
	}
	ris.CodiceBanner, ris.Banner = b.Codice, b.testo()
	if b.Codice != 220 {
		ris.Nota = fmt.Sprintf("il server rifiuta la sessione (codice %d)", b.Codice)
		return ris, nil
	}
	defer s.comando("QUIT")

	r, err := s.comando("FEAT")
	if err != nil {
		return nil, fmt.Errorf("FEAT: %w", err)
	}
	if r.Codice == 211 {
		ris.FeatOK = true
		if len(r.Righe) > 2 {
			for _, f := range r.Righe[1 : len(r.Righe)-1] {
				if f = strings.TrimSpace(f); f != "" && len(ris.Funzioni) < 50 {
					ris.Funzioni = append(ris.Funzioni, tronca(f, 100))
				}
			}
		}
		for _, f := range ris.Funzioni {
			u := strings.ToUpper(f)
			if strings.HasPrefix(u, "AUTH ") && (strings.Contains(u, "TLS") || strings.Contains(u, "SSL")) {
				ris.AuthTLS, ris.AuthTLSDa = EsitoSi, "feat"
			}
		}
	}

	r, err = s.comando("USER anonymous")
	if err != nil {
		return nil, fmt.Errorf("USER: %w", err)
	}
	ris.CodiceUser = r.Codice
	switch {
	case r.Codice == 230:
		ris.Anonimo = EsitoSi
	case r.Codice == 331:
		r, err = s.comando("PASS " + password)
		if err != nil {
			return nil, fmt.Errorf("PASS: %w", err)
		}
		ris.CodicePass = r.Codice
		switch {
		case r.Codice == 230 || r.Codice == 202:
			ris.Anonimo = EsitoSi
		case r.Codice >= 500 || r.Codice == 332:
			ris.Anonimo = EsitoNo
		default:
			ris.Anonimo = EsitoIncerto
		}
	case r.Codice >= 500 || r.Codice == 332:
		ris.Anonimo = EsitoNo
	default:
		ris.Anonimo = EsitoIncerto
	}
	if ris.Anonimo != EsitoSi || !elenca {
		return ris, nil
	}

	r, err = s.comando("PWD")
	if err != nil {
		return nil, fmt.Errorf("PWD: %w", err)
	}
	if r.Codice == 257 {
		ris.Cartella = cartellaDa(r.Righe[0])
	}
	voci, oltre, err := elencaRadice(ctx, s)
	if err != nil {
		ris.ErroreList = tronca(pulisci(err.Error()), maxTesto)
	}
	ris.Voci, ris.VociOltre = voci, oltre
	return ris, nil
}
