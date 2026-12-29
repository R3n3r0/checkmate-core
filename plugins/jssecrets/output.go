package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/secretmask"
)

func (s *scansione) output() plugincontract.Output {
	asset := s.b.Sito.Scheme + "://" + strings.ToLower(s.b.Sito.Host)
	// Tutti i valori trovati: nessuno deve uscire, nemmeno dentro un luogo,
	// un endpoint o un host.
	valori := make([]string, 0, len(s.segreti))
	for _, k := range s.ordine {
		valori = append(valori, s.segreti[k].c.Valore)
	}
	sicuro := func(x string) bool { return !secretmask.Trapela(x, valori...) }

	var fs []plugincontract.Finding
	elenco := []any{}
	for _, k := range s.ordine {
		t := s.segreti[k]
		luoghi := make([]string, 0, len(t.luoghi))
		for _, l := range t.luoghi {
			luoghi = append(luoghi, secretmask.Redigi(l, valori...))
		}
		ev := secretmask.Evidenza(ruleset, t.c.Valore)
		ev["rule"], ev["description"], ev["locations"], ev["occurrences"] = t.c.Regola, t.c.Descrizione, luoghi, t.occorrenze
		for k, v := range t.c.Extra {
			ev[k] = v
		}
		primo := ""
		if len(luoghi) > 0 {
			primo = luoghi[0]
		}
		f := plugincontract.Finding{
			Asset: asset, Kind: kindSegreto, Key: t.chiave, Severity: t.c.Gravita,
			Title: "Segreto nel JavaScript pubblico: " + t.c.Descrizione,
			Detail: fmt.Sprintf("Trovato in %s, valore mascherato %s. Chiunque scarichi lo script puo' leggerlo: "+
				"revocare e ruotare la credenziale presso il fornitore, poi toglierla dal codice client (spostare la chiamata su un backend). "+
				"Toglierla dal bundle non basta: le copie in cache, nei CDN e negli archivi restano.", primo, ev["masked"]),
			Evidence:   ev,
			References: []string{"https://cwe.mitre.org/data/definitions/798.html", "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"},
		}
		if f.Normalize() {
			fs = append(fs, f)
		}
		elenco = append(elenco, map[string]any{
			"rule": t.c.Regola, "severity": string(t.c.Gravita), "masked": ev["masked"], "hash": ev["hash"],
			"occurrences": t.occorrenze, "locations": luoghi,
		})
	}
	mappe := []any{}
	for _, m := range s.mappe {
		mu, _ := url.Parse(m.URL)
		chiave := "sourcemap/" + strings.TrimPrefix(mu.EscapedPath(), "/")
		if !strings.EqualFold(mu.Host, s.b.Sito.Host) {
			chiave = "sourcemap/" + strings.ToLower(mu.Host) + mu.EscapedPath()
		}
		dettaglio := "La source map ricostruisce il codice sorgente originale del bundle: nomi, commenti e logica interna diventano leggibili e facilitano la ricerca di vulnerabilita'."
		if m.Contenuti {
			dettaglio += " Contiene il testo dei sorgenti (sourcesContent)."
		}
		dettaglio += " Non pubblicare le .map in produzione (o servirle solo agli strumenti di monitoraggio, con autenticazione)."
		f := plugincontract.Finding{
			Asset: asset, Kind: kindSourceMap, Key: tronca(chiave, 300), Severity: plugincontract.SeverityLow,
			Title:  "Source map pubblica: " + tronca(mu.EscapedPath(), 120),
			Detail: dettaglio,
			Evidence: map[string]any{
				"map_url": m.URL, "script": m.Script, "sources": m.Sorgenti, "sources_content": m.Contenuti, "bytes": m.Byte,
			},
			References: []string{"https://cwe.mitre.org/data/definitions/540.html"},
		}
		if sicuro(f.Key) && f.Normalize() {
			fs = append(fs, f)
		}
		mappe = append(mappe, map[string]any{"url": m.URL, "script": m.Script, "sources": m.Sorgenti, "sources_content": m.Contenuti})
	}

	endpoint := ordinate(s.endpoint, sicuro)
	host := ordinate(s.host, sicuro)
	saltati := map[string]any{}
	for k, v := range s.saltati {
		saltati[k] = v
	}
	res := map[string]any{
		"site": asset, "requests": s.richieste, "bytes": s.byte, "scripts": len(s.righe), "skipped": saltati,
		"source_maps": mappe, "secrets": elenco, "endpoints": len(endpoint), "hosts": len(host),
		"ruleset": ruleset.String(), "warnings": s.avvisi,
	}
	if s.b.Pagina != nil {
		res["page"] = Pulita(s.b.Pagina)
	}
	if s.errore != "" {
		res["error"] = s.errore
	}
	dati := map[string]any{"result": res, "endpoints": endpoint, "hosts": host}
	// Una scansione incompleta farebbe chiudere all'host i finding degli
	// script rimasti senza risposta: meglio non emettere l'uscita findings.
	if s.completo {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(fs)
	} else {
		res["incomplete"] = s.incompleto
	}
	righe := s.righe
	if righe == nil {
		righe = []map[string]any{}
	}
	render, _ := json.Marshal(map[string]any{"rows": righe, "warnings": s.avvisi})
	return plugincontract.Output{Data: dati, Render: render}
}

func ordinate(m map[string]bool, ok func(string) bool) []any {
	l := make([]string, 0, len(m))
	for k := range m {
		if ok(k) {
			l = append(l, k)
		}
	}
	sort.Strings(l)
	out := make([]any, 0, len(l))
	for _, k := range l {
		out = append(out, k)
	}
	return out
}
