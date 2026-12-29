package main

// Fonti di reputazione: AbuseIPDB e VirusTotal. Sono il "reputation-intel"
// della roadmap (sezione 4.4), promosso come provider di threat-intel: gli
// stessi ingressi, le stesse uscite e le stesse regole di proprieta' dei
// finding, invece di un plugin che si sovrapporrebbe a threat-intel e a
// dnsbl-check.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

// AbuseIPDB: GET /check?ipAddress=<ip>&maxAgeInDays=<n>, chiave nell'header
// Key. Senza "verbose": l'elenco delle segnalazioni ha commenti liberi di
// chi segnala, che possono contenere dati personali e non servono al
// finding.
func (f *fonti) AbuseIPDB(ctx context.Context, a enrich.Asset) (Osservazione, error) {
	o := Osservazione{Fonte: "abuseipdb"}
	q := url.Values{"ipAddress": {a.Nome}, "maxAgeInDays": {strconv.Itoa(f.abuseEta)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.abuseipdb+"/check?"+q.Encode(), nil)
	if err != nil {
		return o, fmt.Errorf("richiesta non costruibile")
	}
	req.Header.Set("Key", f.chiaveAbuseIPDB)
	corpo, st, err := f.chiama(ctx, limiteAbuseIPDB, req)
	if err != nil {
		if st == http.StatusUnprocessableEntity {
			return o, fmt.Errorf("AbuseIPDB: indirizzo rifiutato (status 422)")
		}
		return o, fmt.Errorf("AbuseIPDB: %w", err)
	}
	var r struct {
		Dati *struct {
			Fidato      bool   `json:"isWhitelisted"`
			Punteggio   *int   `json:"abuseConfidenceScore"`
			Paese       string `json:"countryCode"`
			Uso         string `json:"usageType"`
			ISP         string `json:"isp"`
			Dominio     string `json:"domain"`
			Tor         bool   `json:"isTor"`
			Segnalaz    int    `json:"totalReports"`
			Segnalatori int    `json:"numDistinctUsers"`
			Ultima      string `json:"lastReportedAt"`
		} `json:"data"`
	}
	if err := json.Unmarshal(corpo, &r); err != nil || r.Dati == nil || r.Dati.Punteggio == nil {
		return o, fmt.Errorf("AbuseIPDB: risposta non interpretabile")
	}
	d := r.Dati
	// Un IP in whitelist (resolver pubblici, crawler noti) o senza
	// segnalazioni nella finestra e' pulito anche con un punteggio residuo.
	if d.Fidato || d.Segnalaz == 0 || *d.Punteggio < f.abusePunteggio {
		return o, nil
	}
	o.Trovato = true
	o.Gravita = plugincontract.SeverityMedium
	if *d.Punteggio >= abusePunteggioAlto {
		o.Gravita = plugincontract.SeverityHigh
	}
	o.Sintesi = fmt.Sprintf("punteggio %d/100, %d segnalazioni da %d utenti in %d giorni", *d.Punteggio, d.Segnalaz, d.Segnalatori, f.abuseEta)
	o.Evidence = map[string]any{
		"abuse_confidence_score": *d.Punteggio, "total_reports": d.Segnalaz, "distinct_reporters": d.Segnalatori,
		"max_age_days": f.abuseEta, "last_reported_at": enrich.Tronca(d.Ultima, 30), "is_tor": d.Tor,
		"country": enrich.Tronca(d.Paese, 4), "usage_type": enrich.Tronca(d.Uso, 60), "isp": enrich.Tronca(d.ISP, 100),
	}
	if d.Dominio != "" {
		o.Evidence["network_domain"] = enrich.Tronca(d.Dominio, 100)
	}
	o.Rif = []string{"https://www.abuseipdb.com/check/" + url.PathEscape(a.Nome)}
	return o, nil
}

// VirusTotal: GET /ip_addresses/<ip> o /domains/<dominio>, chiave
// nell'header x-apikey. Un 404 (NotFoundError) e' un asset mai visto.
func (f *fonti) VirusTotal(ctx context.Context, a enrich.Asset) (Osservazione, error) {
	o := Osservazione{Fonte: "virustotal"}
	coll, pagina := "domains", "domain"
	if a.IP.IsValid() {
		coll, pagina = "ip_addresses", "ip-address"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.vt+"/"+coll+"/"+url.PathEscape(a.Nome), nil)
	if err != nil {
		return o, fmt.Errorf("richiesta non costruibile")
	}
	req.Header.Set("x-apikey", f.chiaveVT)
	corpo, st, err := f.chiama(ctx, limiteVT, req)
	if st == http.StatusNotFound {
		return o, nil
	}
	if err != nil {
		return o, fmt.Errorf("VirusTotal: %w", err)
	}
	var r struct {
		Dati *struct {
			Attributi struct {
				Statistiche *struct {
					Malevoli int `json:"malicious"`
					Sospetti int `json:"suspicious"`
					Innocui  int `json:"harmless"`
					Ignoti   int `json:"undetected"`
					Scaduti  int `json:"timeout"`
				} `json:"last_analysis_stats"`
				Risultati map[string]struct {
					Categoria string `json:"category"`
					Esito     string `json:"result"`
				} `json:"last_analysis_results"`
				Reputazione int   `json:"reputation"`
				DataAnalisi int64 `json:"last_analysis_date"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(corpo, &r); err != nil || r.Dati == nil {
		return o, fmt.Errorf("VirusTotal: risposta non interpretabile")
	}
	s := r.Dati.Attributi.Statistiche
	if s == nil || s.Malevoli < f.vtMotori {
		return o, nil
	}
	var motori []string
	esiti := map[string]bool{}
	for nome, x := range r.Dati.Attributi.Risultati {
		if x.Categoria != "malicious" {
			continue
		}
		motori = append(motori, enrich.Tronca(nome, 40))
		if x.Esito != "" && len(esiti) < maxEtichette {
			esiti[enrich.Tronca(x.Esito, 40)] = true
		}
	}
	sort.Strings(motori)
	if len(motori) > maxCampioni {
		motori = motori[:maxCampioni]
	}
	o.Trovato = true
	o.Gravita = plugincontract.SeverityMedium
	if s.Malevoli >= vtMotoriAlto {
		o.Gravita = plugincontract.SeverityHigh
	}
	o.Sintesi = fmt.Sprintf("%d motori lo segnalano come malevolo e %d come sospetto", s.Malevoli, s.Sospetti)
	o.Evidence = map[string]any{
		"malicious": s.Malevoli, "suspicious": s.Sospetti, "harmless": s.Innocui, "undetected": s.Ignoti,
		"reputation": r.Dati.Attributi.Reputazione, "sample_engines": motori, "verdicts": chiavi(esiti),
	}
	if t := r.Dati.Attributi.DataAnalisi; t > 0 {
		o.Evidence["last_analysis_date"] = time.Unix(t, 0).UTC().Format(time.RFC3339)
	}
	o.Rif = []string{"https://www.virustotal.com/gui/" + pagina + "/" + url.PathEscape(strings.ToLower(a.Nome))}
	return o, nil
}
