package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

// richiedi fa una GET al ritmo di rate_limit, con un ritentativo sugli
// errori di rete. Conta le richieste, i blocchi e gli errori, e ferma la
// scansione quando superano i tetti.
func (s *scanner) richiedi(ctx context.Context, p string) (*Risposta, error) {
	for tentativo := 0; ; tentativo++ {
		if s.richieste.Add(1) > int64(s.massimo) {
			s.fermati(errTetto.Error())
			return nil, errTetto
		}
		select {
		case <-ctx.Done():
			return nil, errFermo
		case <-s.tick:
		}
		r, err := s.get(ctx, p)
		if err != nil {
			if ctx.Err() != nil {
				return nil, errFermo
			}
			if tentativo == 0 && !errors.Is(err, netguard.ErrBloccato) {
				continue
			}
			if s.errori.Add(1) >= maxErrori {
				s.fermati(fmt.Sprintf("%d errori di rete", maxErrori))
			}
			return nil, errors.New(pulisci(err))
		}
		if Bloccato(r) {
			s.blocchi.Add(1)
			if s.consecutivi.Add(1) >= maxBlocchiConsecutivi {
				s.fermati("bloccato")
			}
			return nil, errBlocco
		}
		s.consecutivi.Store(0)
		return r, nil
	}
}

func (s *scanner) get(ctx context.Context, p string) (*Risposta, error) {
	ctx, cancel := context.WithTimeout(ctx, timeoutRichiesta)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url(p), nil)
	if err != nil {
		return nil, fmt.Errorf("richiesta non valida: %s", netguard.SenzaURL(err))
	}
	req.Header.Set("User-Agent", "checkmate-content-discovery/0.1")
	req.Header.Set("Accept", "*/*")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	corpo, err := io.ReadAll(io.LimitReader(resp.Body, maxCorpo))
	if err != nil {
		return nil, err
	}
	// Il resto del corpo si scarta senza leggerlo: la connessione si chiude.
	return &Risposta{Status: resp.StatusCode, Header: resp.Header, Corpo: corpo}, nil
}

// pulisci toglie la URL dagli errori e accorcia i blocchi di netguard.
func pulisci(err error) string {
	err = netguard.SenzaURL(err)
	s := err.Error()
	if errors.Is(err, netguard.ErrBloccato) {
		if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
			return s[i:]
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(s, "deadline exceeded") || strings.Contains(s, "Client.Timeout") {
		return "tempo scaduto"
	}
	return tronca(s, 300)
}
