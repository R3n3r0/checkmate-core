package main

import (
	"context"
	"strings"
	"sync"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugins/enrich"
)

const maxPTR = 4

// sonde esegue PTR e handshake TLS sugli indirizzi, in parallelo.
type sonde struct {
	o        opzioni
	resolver string
	dns      interrogatore
	tls      bool

	mu        sync.Mutex
	query     int
	handshake int
}

func (s *sonde) esegui(ctx context.Context, indirizzi []*indirizzo) {
	sem := make(chan struct{}, s.o.concorrenza)
	var wg sync.WaitGroup
	for _, a := range indirizzi {
		if ctx.Err() != nil {
			a.errore = "tempo esaurito"
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(a *indirizzo) {
			defer wg.Done()
			defer func() { <-sem }()
			if s.o.ptr {
				s.ptr(ctx, a)
			}
			if s.tls {
				s.certificato(ctx, a)
			}
		}(a)
	}
	wg.Wait()
}

// ptr risolve il reverse DNS. NXDOMAIN e NOERROR sono un controllo
// riuscito; SERVFAIL e REFUSED sono frequenti sulle zone inverse delegate
// male e valgono "nessun PTR", con lo stato registrato; un resolver che non
// risponde rende il controllo incompleto.
func (s *sonde) ptr(ctx context.Context, a *indirizzo) {
	inv, err := dns.ReverseAddr(a.IP.String())
	if err != nil {
		a.PTRStato, a.errore = "error", "indirizzo non invertibile"
		return
	}
	s.mu.Lock()
	s.query++
	s.mu.Unlock()
	m, err := s.dns.Chiedi(ctx, s.resolver, inv, dns.TypePTR)
	if err != nil {
		a.PTRStato, a.errore = "error", err.Error()
		return
	}
	switch m.Rcode {
	case dns.RcodeSuccess:
		a.PTRStato = "ok"
		for _, rr := range m.Answer {
			p, ok := rr.(*dns.PTR)
			if !ok || len(a.PTR) >= maxPTR {
				continue
			}
			if n, ok := enrich.ValidaDominio(p.Ptr); ok {
				a.PTR = aggiungiUnico(a.PTR, n)
			}
		}
	case dns.RcodeNameError:
		a.PTRStato = "nxdomain"
	case dns.RcodeServerFailure:
		a.PTRStato = "servfail"
	case dns.RcodeRefused:
		a.PTRStato = "refused"
	default:
		a.PTRStato, a.errore = "error", "il resolver ha risposto "+dns.RcodeToString[m.Rcode]
	}
}

// certificato legge i SAN del certificato con un solo handshake. Un
// indirizzo che non risponde o rifiuta non e' un errore: non ha TLS.
func (s *sonde) certificato(ctx context.Context, a *indirizzo) {
	if verificaIP(a.IP) != nil {
		return
	}
	s.mu.Lock()
	s.handshake++
	s.mu.Unlock()
	e := &esitoTLS{Porta: s.o.tlsPorta}
	a.TLS = e
	c, err := stretta(ctx, a.IP, s.o.tlsPorta, s.o.timeoutQ)
	if err != nil {
		return
	}
	e.Riuscito = true
	e.Emittente = enrich.Tronca(pulisciTesto(c.Emittente), maxTestoRDAP)
	for _, n := range c.Nomi {
		n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
		base := strings.TrimPrefix(n, "*.")
		if _, ok := enrich.ValidaDominio(base); !ok || len(e.Nomi) >= maxNomiTLS {
			continue
		}
		e.Nomi = aggiungiUnico(e.Nomi, n)
	}
}
