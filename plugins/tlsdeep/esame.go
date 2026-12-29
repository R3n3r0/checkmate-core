package main

import (
	"context"
	"fmt"
	"net/netip"

	"go-va-continous-scanner/plugins/enrich"
)

// esitoVersione e' cio' che un indirizzo accetta in una versione.
type esitoVersione struct {
	Accettata bool     `json:"accepted"`
	Suite     []string `json:"suites,omitempty"`
	// OrdineServer: nil = non determinabile (una suite sola).
	OrdineServer *bool `json:"server_order,omitempty"`
	ids          []uint16
}

// esitoIndirizzo e' l'esame di un indirizzo su una porta.
type esitoIndirizzo struct {
	IP        string                    `json:"address"`
	Versioni  map[string]*esitoVersione `json:"versions"`
	JARM      string                    `json:"jarm,omitempty"`
	Revoca    *EsitoRevoca              `json:"revocation,omitempty"`
	SSLBL     string                    `json:"sslbl,omitempty"`
	SHA1      string                    `json:"sha1,omitempty"`
	Handshake int                       `json:"handshakes"`
	Errore    string                    `json:"error,omitempty"`
	Avvisi    []string                  `json:"warnings,omitempty"`
}

type esitoPorta struct {
	Porta     int               `json:"port"`
	Servizio  string            `json:"service"`
	Indirizzi []*esitoIndirizzo `json:"addresses"`
}

type esame struct {
	o    opzioni
	host string
	crl  *cacheCRL

	indirizzi  []netip.Addr
	porte      []*esitoPorta
	avvisi     []string
	incompleto string
	errore     string
	righe      []map[string]any
	sslbl      map[string]string
	sslblErr   error
	sslblFatto bool
}

func (e *esame) avvisa(format string, args ...any) {
	if len(e.avvisi) < maxAvvisi {
		e.avvisi = append(e.avvisi, fmt.Sprintf(format, args...))
	}
}

func (e *esame) incompleta(motivo string) {
	if e.incompleto == "" {
		e.incompleto = motivo
	}
}

func (e *esame) riga(porta int, ind, check, esito, sev, dettaglio string) {
	if len(e.righe) < maxRigheTabella {
		e.righe = append(e.righe, map[string]any{"port": porta, "address": ind, "check": check, "outcome": esito, "severity": sev, "detail": dettaglio})
	}
}

func (e *esame) esegui(ctx context.Context) {
	if ip, err := netip.ParseAddr(e.host); err == nil {
		e.indirizzi = []netip.Addr{ip.Unmap()}
	} else {
		ind, err := risolvi(ctx, e.host)
		if err != nil {
			e.errore = "risoluzione di " + e.host + " fallita: " + enrich.ErroreDNS(err)
			return
		}
		if len(ind) == 0 {
			e.errore = e.host + " non ha indirizzi A/AAAA"
			return
		}
		e.indirizzi = ind
	}
	if !e.o.Tutti {
		e.indirizzi = e.indirizzi[:1]
	}
	if len(e.indirizzi) > e.o.MaxInd {
		e.avvisa("%d indirizzi, esaminati i primi %d (max_addresses)", len(e.indirizzi), e.o.MaxInd)
		e.indirizzi = e.indirizzi[:e.o.MaxInd]
	}
	for _, p := range e.o.Porte {
		ep := &esitoPorta{Porta: p, Servizio: servizioDi(p, e.o.Servizi)}
		e.porte = append(e.porte, ep)
		for _, ip := range e.indirizzi {
			if ctx.Err() != nil {
				return
			}
			ep.Indirizzi = append(ep.Indirizzi, e.esaminaIndirizzo(ctx, ip, ep))
		}
	}
}
