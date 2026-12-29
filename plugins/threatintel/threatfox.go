package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

// ThreatFox: search_ioc con ricerca larga, filtrata qui: un IP compare negli
// IOC di tipo "ip:port", un dominio in quelli "domain" e "url".
func (f *fonti) ThreatFox(ctx context.Context, a enrich.Asset) (Osservazione, error) {
	o := Osservazione{Fonte: "threatfox"}
	corpoReq, _ := json.Marshal(map[string]any{"query": "search_ioc", "search_term": a.Nome, "exact_match": false})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.threatfox+"/", bytes.NewReader(corpoReq))
	if err != nil {
		return o, fmt.Errorf("richiesta non costruibile")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Auth-Key", f.chiaveAbuse)
	corpo, _, err := f.chiama(ctx, limiteAbuse, req)
	if err != nil {
		return o, fmt.Errorf("ThreatFox: %w", err)
	}
	var r struct {
		Stato string          `json:"query_status"`
		Dati  json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(corpo, &r); err != nil {
		return o, fmt.Errorf("ThreatFox: risposta non interpretabile")
	}
	switch r.Stato {
	case "no_result", "no_results":
		return o, nil
	case "ok":
	default:
		return o, fmt.Errorf("ThreatFox: query_status %q", enrich.Tronca(r.Stato, 40))
	}
	var iocs []struct {
		IOC        string   `json:"ioc"`
		TipoIOC    string   `json:"ioc_type"`
		Minaccia   string   `json:"threat_type"`
		Malware    string   `json:"malware_printable"`
		Confidenza int      `json:"confidence_level"`
		Primo      string   `json:"first_seen"`
		Ultimo     string   `json:"last_seen"`
		Rif        string   `json:"reference"`
		Etichette  []string `json:"tags"`
		ID         any      `json:"id"`
	}
	// Con zero risultati "data" puo' essere una stringa.
	if err := json.Unmarshal(r.Dati, &iocs); err != nil {
		return o, nil
	}
	minacce, malware, etichette := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var campioni []string
	conf, n := 0, 0
	primo, ultimo := "", ""
	alta := false
	for _, x := range iocs {
		if !corrisponde(a, x.IOC, x.TipoIOC) {
			continue
		}
		n++
		if x.Minaccia != "" {
			minacce[enrich.Tronca(x.Minaccia, 40)] = true
		}
		if x.Malware != "" && len(malware) < maxEtichette {
			malware[enrich.Tronca(x.Malware, 60)] = true
		}
		for _, e := range x.Etichette {
			if len(etichette) < maxEtichette {
				etichette[enrich.Tronca(e, 40)] = true
			}
		}
		if x.Confidenza > conf {
			conf = x.Confidenza
		}
		if primo == "" || (x.Primo != "" && x.Primo < primo) {
			primo = enrich.Tronca(x.Primo, 30)
		}
		if x.Ultimo > ultimo {
			ultimo = enrich.Tronca(x.Ultimo, 30)
		}
		if len(campioni) < maxCampioni {
			campioni = append(campioni, enrich.Tronca(x.IOC, 200))
		}
		if (x.Minaccia == "botnet_cc" || x.Minaccia == "payload_delivery") && x.Confidenza >= 50 {
			alta = true
		}
	}
	if n == 0 {
		return o, nil
	}
	o.Trovato = true
	o.Gravita = plugincontract.SeverityMedium
	if alta {
		o.Gravita = plugincontract.SeverityHigh
	}
	o.Sintesi = fmt.Sprintf("%d IOC: %s", n, strings.Join(chiavi(malware), ", "))
	o.Evidence = map[string]any{
		"iocs": n, "threat_types": chiavi(minacce), "malware": chiavi(malware), "tags": chiavi(etichette),
		"max_confidence": conf, "first_seen": primo, "last_seen": ultimo, "sample_iocs": campioni,
	}
	o.Rif = []string{"https://threatfox.abuse.ch/browse.php?search=ioc%3A" + url.QueryEscape(a.Nome)}
	return o, nil
}

// corrisponde dice se un IOC di ThreatFox riguarda proprio l'asset (la
// ricerca larga riporta anche 11.2.3.4 per 1.2.3.4).
func corrisponde(a enrich.Asset, ioc, tipo string) bool {
	ioc = strings.ToLower(strings.TrimSpace(ioc))
	switch tipo {
	case "ip:port":
		if i := strings.LastIndexByte(ioc, ':'); i > 0 {
			h := strings.Trim(ioc[:i], "[]")
			if b, ok := enrich.ParseAsset(h); ok {
				return b.Nome == a.Nome
			}
		}
		return false
	case "domain", "url":
		b, ok := enrich.ParseAsset(ioc)
		return ok && b.Nome == a.Nome
	}
	b, ok := enrich.ParseAsset(ioc)
	return ok && b.Nome == a.Nome
}
