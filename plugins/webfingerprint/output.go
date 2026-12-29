package main

import (
	"encoding/json"
	"errors"
	"net"
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

func (a *analisi) output() plugincontract.Output {
	res := map[string]any{"url": Pulita(a.base), "requests": a.richieste, "ruleset": a.tab.Versione}
	dati := map[string]any{"result": res}
	righe := []map[string]any{}
	tecnologie := []any{}
	servizi := []any{}
	if a.errore != "" {
		res["error"] = a.errore
		res["warnings"] = a.avvisi
		render, _ := json.Marshal(map[string]any{"rows": righe, "warnings": append([]string{a.errore}, a.avvisi...)})
		dati["services"], dati["technologies"], dati["favicons"] = servizi, tecnologie, []any{}
		// Nessuna risposta: l'uscita findings resta muta, i finding aperti
		// restano aperti.
		return plugincontract.Output{Data: dati, Render: render}
	}
	host, porta := hostPorta(a.finale)
	servizio := a.finale.Scheme
	for _, t := range a.tecnol {
		m := map[string]any{
			"name": t.Nome, "label": t.Etichetta, "version": t.Versione, "categories": t.Categorie,
			"confidence": t.Confidenza, "sources": t.Fonti, "cpe": t.CPE23(), "eol_product": t.EOL,
		}
		eolTxt := ""
		if e := a.eolEsiti[t.Nome]; e != nil {
			m["eol"] = e
			if e["eol"] == true {
				eolTxt = "fuori supporto"
				if d, _ := e["eol_date"].(string); d != "" {
					eolTxt += " dal " + d
				}
			} else {
				eolTxt = "supportato"
			}
		}
		tecnologie = append(tecnologie, m)
		righe = append(righe, map[string]any{
			"name": t.Etichetta, "version": t.Versione, "categories": strings.Join(t.Categorie, ", "),
			"confidence": t.Confidenza, "cpe": t.CPE23(), "eol": eolTxt,
		})
		if t.CPE != "" {
			servizi = append(servizi, map[string]any{
				"host": host, "port": porta, "protocol": "tcp", "service": servizio,
				"product": t.Etichetta, "version": t.Versione, "cpe": t.CPE23(),
				"url": Origine(a.finale), "confidence": t.Confidenza, "source": "web-fingerprint",
			})
		}
	}
	favicon := make([]any, 0, len(a.favicon))
	for _, f := range a.favicon {
		favicon = append(favicon, f)
	}
	sort.SliceStable(righe, func(i, j int) bool { return righe[i]["name"].(string) < righe[j]["name"].(string) })
	res["final_url"] = Pulita(a.finale)
	res["status"] = a.status
	res["technologies"] = len(a.tecnol)
	res["warnings"] = a.avvisi
	res["findings"] = len(a.findings)
	dati["services"], dati["technologies"], dati["favicons"] = servizi, tecnologie, favicon
	if a.o.EmettiRisposte {
		dati["responses"] = a.risposte
	}
	if a.eolCompleto {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(a.findings)
	} else {
		res["incomplete"] = "verifica EOL non riuscita per almeno un prodotto: findings non emessi, per non risolvere quelli aperti"
	}
	render, _ := json.Marshal(map[string]any{"rows": righe, "warnings": a.avvisi})
	return plugincontract.Output{Data: dati, Render: render}
}

// pulisci toglie la URL dagli errori e accorcia i blocchi di netguard.
func pulisci(err error) string {
	err = netguard.SenzaURL(err)
	s := err.Error()
	if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
		return s[i:]
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return tronca(s, 300)
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
