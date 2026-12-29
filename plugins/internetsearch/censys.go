package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"

	"go-va-continous-scanner/plugins/enrich"
)

type censysServizio struct {
	Porta      int    `json:"port"`
	Protocollo string `json:"protocol"`
	Trasporto  string `json:"transport_protocol"`
}

type censysRisposta struct {
	Risultato struct {
		Hits []struct {
			Host *struct {
				Risorsa struct {
					IP  string `json:"ip"`
					DNS struct {
						Nomi []string `json:"names"`
					} `json:"dns"`
					Servizi []censysServizio `json:"services"`
					AS      struct {
						Nome string `json:"name"`
					} `json:"autonomous_system"`
				} `json:"resource"`
			} `json:"host_v1"`
			Web *struct {
				Risorsa struct {
					Nome  string `json:"hostname"`
					Porta int    `json:"port"`
				} `json:"resource"`
			} `json:"web_property_v1"`
		} `json:"hits"`
		Prossima string  `json:"next_page_token"`
		Totale   float64 `json:"total_hits"`
	} `json:"result"`
}

func censysCerca(ctx context.Context, hc *http.Client, base string, o opzioni, query, token string) (*censysRisposta, error) {
	corpo := map[string]any{"query": query, "page_size": perPagina}
	if token != "" {
		corpo["page_token"] = token
	}
	b, _ := json.Marshal(corpo)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v3/global/search/query", bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("richiesta non costruibile")
	}
	req.Header.Set("Authorization", "Bearer "+o.chiave)
	req.Header.Set("Content-Type", "application/json")
	if o.org != "" {
		req.Header.Set("X-Organization-ID", o.org)
	}
	out, err := chiedi(ctx, hc, provCensys, req)
	if err != nil {
		return nil, err
	}
	var r censysRisposta
	if err := json.Unmarshal(out, &r); err != nil {
		return nil, fmt.Errorf("Censys: risposta non interpretabile")
	}
	if len(r.Risultato.Prossima) > maxTokenPagina {
		r.Risultato.Prossima = ""
	}
	return &r, nil
}

func eseguiCensys(ctx context.Context, hc *http.Client, base string, o opzioni, r *raccolta) (*esito, error) {
	e := &esito{completo: true, residui: stimaSenzaSaldo}
fuori:
	for _, q := range o.query {
		stat := map[string]any{"query": enrich.Tronca(q, 80)}
		e.perQuery = append(e.perQuery, stat)
		token, letti, pagine := "", 0, 0
		for {
			if e.spesi+creditoPerPagina > o.crediti {
				e.troncato = true
				e.avvisa(fmt.Sprintf("budget di %d crediti raggiunto: %s letta per %d pagine", o.crediti, enrich.Tronca(q, 60), pagine))
				stat["read"], stat["pages"] = letti, pagine
				break fuori
			}
			if ctx.Err() != nil {
				e.completo = false
				break fuori
			}
			pag, err := censysCerca(ctx, hc, base, o, q, token)
			if err != nil {
				if _, ok := err.(*errChiave); ok {
					return nil, err
				}
				e.completo = false
				e.avvisa(fmt.Sprintf("%s, pagina %d: %v", enrich.Tronca(q, 60), pagine+1, err))
				break
			}
			e.spesi += creditoPerPagina
			pagine++
			stat["total"] = int(pag.Risultato.Totale)
			for _, h := range pag.Risultato.Hits {
				letti++
				ok := true
				switch {
				case h.Host != nil:
					res := h.Host.Risorsa
					porta, tr := 0, ""
					if len(res.Servizi) > 0 {
						porta, tr = res.Servizi[0].Porta, trasporto(res.Servizi[0].Trasporto)
					}
					ok = r.host(q, res.IP, res.DNS.Nomi, porta, tr, res.AS.Nome, protocolli(res.Servizi), "")
				case h.Web != nil:
					res := h.Web.Risorsa
					// L'hostname di una web property e' un nome o un IP.
					if _, err := netip.ParseAddr(res.Nome); err == nil {
						ok = r.host(q, res.Nome, nil, res.Porta, "tcp", "", "", "")
					} else {
						ok = r.host(q, "", []string{res.Nome}, res.Porta, "tcp", "", "", "")
					}
				}
				if !ok {
					e.troncato = true
					e.avvisa(fmt.Sprintf("max_results (%d) raggiunto: la ricerca si ferma", o.risultati))
					stat["read"], stat["pages"] = letti, pagine
					break fuori
				}
			}
			token = pag.Risultato.Prossima
			if token == "" || len(pag.Risultato.Hits) == 0 {
				break
			}
		}
		stat["read"], stat["pages"] = letti, pagine
	}
	return e, nil
}
