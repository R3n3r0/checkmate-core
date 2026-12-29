package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

// URLhaus: host lookup.
func (f *fonti) URLhaus(ctx context.Context, a enrich.Asset) (Osservazione, error) {
	o := Osservazione{Fonte: "urlhaus"}
	form := url.Values{"host": {a.Nome}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.urlhaus+"/host/", strings.NewReader(form.Encode()))
	if err != nil {
		return o, fmt.Errorf("richiesta non costruibile")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Auth-Key", f.chiaveAbuse)
	corpo, _, err := f.chiama(ctx, limiteAbuse, req)
	if err != nil {
		return o, fmt.Errorf("URLhaus: %w", err)
	}
	var r struct {
		Stato    string `json:"query_status"`
		URLCount any    `json:"url_count"`
		Rif      string `json:"urlhaus_reference"`
		URLs     []struct {
			URL       string   `json:"url"`
			Stato     string   `json:"url_status"`
			Minaccia  string   `json:"threat"`
			Etichette []string `json:"tags"`
			Aggiunto  string   `json:"date_added"`
		} `json:"urls"`
		Blacklist map[string]any `json:"blacklists"`
	}
	if err := json.Unmarshal(corpo, &r); err != nil {
		return o, fmt.Errorf("URLhaus: risposta non interpretabile")
	}
	switch r.Stato {
	case "no_results":
		return o, nil
	case "ok":
	default:
		return o, fmt.Errorf("URLhaus: query_status %q", enrich.Tronca(r.Stato, 40))
	}
	if len(r.URLs) == 0 {
		return o, nil
	}
	online := 0
	minacce := map[string]bool{}
	etichette := map[string]bool{}
	var campioni []string
	ultimo := ""
	for _, u := range r.URLs {
		if u.Stato == "online" {
			online++
		}
		if u.Minaccia != "" {
			minacce[enrich.Tronca(u.Minaccia, 40)] = true
		}
		for _, e := range u.Etichette {
			if len(etichette) < maxEtichette {
				etichette[enrich.Tronca(e, 40)] = true
			}
		}
		if len(campioni) < maxCampioni {
			campioni = append(campioni, enrich.Tronca(u.URL, 200))
		}
		if u.Aggiunto > ultimo {
			ultimo = enrich.Tronca(u.Aggiunto, 30)
		}
	}
	o.Trovato = true
	o.Gravita = plugincontract.SeverityMedium
	if online > 0 {
		o.Gravita = plugincontract.SeverityHigh
	}
	o.Sintesi = fmt.Sprintf("%d URL di malware, %d online", len(r.URLs), online)
	o.Evidence = map[string]any{
		"urls": len(r.URLs), "online": online, "threats": chiavi(minacce), "tags": chiavi(etichette),
		"sample_urls": campioni, "last_added": ultimo,
	}
	if bl := blacklist(r.Blacklist); len(bl) > 0 {
		o.Evidence["blacklists"] = bl
	}
	if strings.HasPrefix(r.Rif, "https://urlhaus.abuse.ch/") {
		o.Rif = []string{r.Rif}
	} else {
		o.Rif = []string{"https://urlhaus.abuse.ch/host/" + url.PathEscape(a.Nome) + "/"}
	}
	return o, nil
}

func blacklist(m map[string]any) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if s, ok := v.(string); ok && s != "not listed" && len(out) < 5 {
			out[enrich.Tronca(k, 30)] = enrich.Tronca(s, 40)
		}
	}
	return out
}
