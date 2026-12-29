package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
)

// Risposta e' cio' che di una GET / serve al confronto.
type Risposta struct {
	Status   int    `json:"status"`
	Server   string `json:"server,omitempty"`
	Titolo   string `json:"title,omitempty"`
	Location string `json:"location,omitempty"`
	Impronta string `json:"body_hash,omitempty"`
	Lungh    int    `json:"body_length"`
	SPKI     string `json:"spki,omitempty"`
	header   http.Header
	cert     *x509.Certificate
}

// segnale e' come un provider e' stato riconosciuto.
type segnale struct {
	Provider string `json:"provider"`
	Nome     string `json:"name"`
	WAF      bool   `json:"waf"`
	// Da: cname, ip, header.
	Da []string `json:"signals"`
}

// esitoOrigine e' la prova di un IP candidato.
type esitoOrigine struct {
	IP string `json:"ip"`
	// Esito: bypass, different, unreachable, tls-error, edge (l'IP e' di un
	// provider e non si prova).
	Esito        string `json:"outcome"`
	Status       int    `json:"status,omitempty"`
	CorpoUguale  bool   `json:"body_match"`
	TitoloUguale bool   `json:"title_match"`
	LocUguale    bool   `json:"location_match"`
	CertNome     bool   `json:"cert_matches_host"`
	SPKIUguale   bool   `json:"spki_match"`
	Errore       string `json:"error,omitempty"`
}

// esitoNome e' l'esame di un nome.
type esitoNome struct {
	Host string `json:"host"`
	// Stato: protected, unprotected, unreachable, nxdomain, error.
	Stato     string          `json:"state"`
	CNAME     string          `json:"cname,omitempty"`
	Indirizzi []string        `json:"addresses"`
	Edge      []string        `json:"edge_addresses,omitempty"`
	Diretti   []string        `json:"direct_addresses,omitempty"`
	Provider  []*segnale      `json:"providers,omitempty"`
	Edge0     *Risposta       `json:"edge_response,omitempty"`
	Origini   []*esitoOrigine `json:"origins,omitempty"`
	Errore    string          `json:"error,omitempty"`
}

type esame struct {
	o       opzioni
	iv      etichettatore
	ris     risolutore
	origini []netip.Addr

	nomi       []*esitoNome
	avvisi     []string
	incompleto string
	prove      int
	mu         sync.Mutex
}

func (e *esame) avvisa(format string, args ...any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.avvisi) < maxAvvisi {
		e.avvisi = append(e.avvisi, fmt.Sprintf(format, args...))
	}
}

func (e *esame) incompleta(motivo string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.incompleto == "" {
		e.incompleto = motivo
	}
}

func (e *esame) esegui(ctx context.Context, nomi []string) {
	e.nomi = make([]*esitoNome, len(nomi))
	lavoro := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < e.o.Paralleli; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range lavoro {
				e.nomi[i] = e.esaminaNome(ctx, nomi[i])
			}
		}()
	}
	for i := range nomi {
		if ctx.Err() != nil {
			e.nomi[i] = &esitoNome{Host: nomi[i], Stato: "error", Errore: "tempo scaduto prima dell'esame"}
			continue
		}
		lavoro <- i
	}
	close(lavoro)
	wg.Wait()

	// Le origini si provano dopo: servono le risposte dell'edge di tutti i
	// nomi, e il tetto max_probes vale per l'intera esecuzione.
	if !e.o.Origini || len(e.origini) == 0 {
		return
	}
	type coppia struct {
		n  *esitoNome
		ip netip.Addr
		eo *esitoOrigine
	}
	var coppie []coppia
	for _, n := range e.nomi {
		if n.Stato != "protected" || n.Edge0 == nil {
			continue
		}
		propri := map[string]bool{}
		for _, a := range n.Indirizzi {
			propri[a] = true
		}
		for _, ip := range e.origini {
			if propri[ip.String()] {
				// E' gia' un indirizzo del nome: lo dice mixed-edge.
				continue
			}
			eo := &esitoOrigine{IP: ip.String()}
			n.Origini = append(n.Origini, eo)
			if p := e.iv.Edge(ip); p != "" {
				eo.Esito = "edge"
				continue
			}
			if len(coppie) >= e.o.MaxProbe {
				eo.Esito = "skipped"
				e.incompleta(fmt.Sprintf("prove di origine oltre max_probes (%d)", e.o.MaxProbe))
				continue
			}
			coppie = append(coppie, coppia{n, ip, eo})
		}
	}
	e.prove = len(coppie)
	lavoroC := make(chan coppia)
	var wg2 sync.WaitGroup
	for w := 0; w < e.o.Paralleli; w++ {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			for c := range lavoroC {
				e.provaOrigine(ctx, c.n, c.ip, c.eo)
			}
		}()
	}
	for _, c := range coppie {
		if ctx.Err() != nil {
			c.eo.Esito, c.eo.Errore = "skipped", "tempo scaduto"
			continue
		}
		lavoroC <- c
	}
	close(lavoroC)
	wg2.Wait()
}
