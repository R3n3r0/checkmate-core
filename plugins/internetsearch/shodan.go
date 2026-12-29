package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugins/enrich"
)

// costoShodan: la prima pagina e' gratuita solo senza filtri; le altre
// costano sempre un credito (documentazione di /shodan/host/search). Un
// filtro e' un "nome:valore"; nel dubbio si conta come filtro.
func costoShodan(query string, pagina int) int {
	if pagina > 1 || strings.Contains(query, ":") {
		return creditoPerPagina
	}
	return 0
}

type shodanInfo struct {
	Crediti *int   `json:"query_credits"`
	Piano   string `json:"plan"`
}

type shodanRicerca struct {
	Totale   int `json:"total"`
	Risposte []struct {
		IP        string   `json:"ip_str"`
		Porta     int      `json:"port"`
		Trasporto string   `json:"transport"`
		Nomi      []string `json:"hostnames"`
		Org       string   `json:"org"`
		Prodotto  string   `json:"product"`
		Quando    string   `json:"timestamp"`
	} `json:"matches"`
}

func shodanGet(ctx context.Context, hc *http.Client, base, percorso string, q url.Values, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+percorso+"?"+q.Encode(), nil)
	if err != nil {
		return fmt.Errorf("richiesta non costruibile")
	}
	corpo, err := chiedi(ctx, hc, provShodan, req)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(corpo, dst); err != nil {
		return fmt.Errorf("Shodan: risposta non interpretabile")
	}
	return nil
}

func eseguiShodan(ctx context.Context, hc *http.Client, base string, o opzioni, r *raccolta) (*esito, error) {
	e := &esito{completo: true, residui: stimaSenzaSaldo}
	chiave := url.Values{"key": {o.chiave}}
	// Il saldo e' gratuito: serve a non chiedere pagine che il piano non
	// puo' pagare.
	var info shodanInfo
	if err := shodanGet(ctx, hc, base, "/api-info", chiave, &info); err != nil {
		if _, ok := err.(*errChiave); ok {
			return nil, err
		}
		e.completo = false
		e.avvisa("saldo dei crediti non letto: " + err.Error())
		return e, nil
	}
	e.piano = enrich.Tronca(info.Piano, 40)
	if info.Crediti != nil {
		e.residui = *info.Crediti
	}
fuori:
	for _, q := range o.query {
		stat := map[string]any{"query": enrich.Tronca(q, 80)}
		e.perQuery = append(e.perQuery, stat)
		// Il conteggio e' gratuito e dice quante pagine servono.
		var conto shodanRicerca
		if err := shodanGet(ctx, hc, base, "/shodan/host/count", url.Values{"key": {o.chiave}, "query": {q}}, &conto); err != nil {
			if _, ok := err.(*errChiave); ok {
				return nil, err
			}
			e.completo = false
			e.avvisa(fmt.Sprintf("%s: conteggio fallito (%v)", enrich.Tronca(q, 60), err))
			continue
		}
		stat["total"] = conto.Totale
		pagine := (min(conto.Totale, o.risultati) + perPagina - 1) / perPagina
		pagine = min(pagine, maxPagineShodan)
		costo := 0
		for p := 1; p <= pagine; p++ {
			costo += costoShodan(q, p)
		}
		stat["pages_needed"], stat["credits_needed"] = pagine, costo
		e.stimaTotal += costo
		if o.stima {
			continue
		}
		letti := 0
		for p := 1; p <= pagine; p++ {
			c := costoShodan(q, p)
			if c > 0 && e.spesi+c > o.crediti {
				e.troncato = true
				e.avvisa(fmt.Sprintf("budget di %d crediti raggiunto: %s letta fino alla pagina %d di %d", o.crediti, enrich.Tronca(q, 60), p-1, pagine))
				break fuori
			}
			if c > 0 && e.residui != stimaSenzaSaldo && e.residui-e.spesi < c {
				e.troncato = true
				e.avvisa("crediti del piano Shodan esauriti: la ricerca si ferma")
				break fuori
			}
			if ctx.Err() != nil {
				e.completo = false
				break fuori
			}
			var pag shodanRicerca
			err := shodanGet(ctx, hc, base, "/shodan/host/search", url.Values{"key": {o.chiave}, "query": {q}, "page": {strconv.Itoa(p)}, "minify": {"true"}}, &pag)
			if err != nil {
				if _, ok := err.(*errChiave); ok {
					return nil, err
				}
				e.completo = false
				e.avvisa(fmt.Sprintf("%s, pagina %d: %v", enrich.Tronca(q, 60), p, err))
				break
			}
			e.spesi += c
			for _, m := range pag.Risposte {
				letti++
				if !r.host(q, m.IP, m.Nomi, m.Porta, trasporto(m.Trasporto), m.Org, m.Prodotto, m.Quando) {
					e.troncato = true
					e.avvisa(fmt.Sprintf("max_results (%d) raggiunto: la ricerca si ferma", o.risultati))
					stat["read"] = letti
					break fuori
				}
			}
			if len(pag.Risposte) < perPagina {
				break
			}
		}
		stat["read"] = letti
	}
	return e, nil
}
