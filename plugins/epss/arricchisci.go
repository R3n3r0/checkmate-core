package main

import (
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

// Arricchisci applica i punteggi ai finding.
func Arricchisci(fs []plugincontract.Finding, punteggi map[string]Punteggio, o opzioni) (tutti, toccati []plugincontract.Finding, righe []map[string]any) {
	asset := map[string][]string{}
	tutti = []plugincontract.Finding{}
	for _, f := range fs {
		f = enrich.Copia(f)
		// Con piu' CVE (evidence.cves di scanner-vuln, vendor-advisory, ssvc)
		// conta la piu' probabile da sfruttare.
		ids := enrich.CVEsDi(f)
		var (
			id      string
			p       Punteggio
			trovato bool
		)
		for _, c := range ids {
			if x, ok := punteggi[c]; ok && (!trovato || x.EPSS > p.EPSS) {
				id, p, trovato = c, x, true
			}
		}
		if !trovato {
			tutti = append(tutti, f)
			continue
		}
		oltre := p.EPSS >= o.soglia || (o.sogliaPerc > 0 && p.Percentile >= o.sogliaPerc)
		minima := plugincontract.Severity("")
		if oltre {
			minima = o.sev
		}
		ev := map[string]any{"epss": p.EPSS, "percentile": p.Percentile, "date": p.Data, "threshold": o.soglia}
		if len(ids) > 1 {
			ev["cve"] = id
		}
		enrich.Arricchisci(&f, "epss", ev, []string{riferimentoEPS}, minima)
		tutti = append(tutti, f)
		if oltre {
			toccati = append(toccati, f)
		}
		for _, c := range ids {
			if _, ok := punteggi[c]; ok && !contiene(asset[c], f.Asset) {
				asset[c] = append(asset[c], f.Asset)
			}
		}
	}
	righe = []map[string]any{}
	ids := make([]string, 0, len(punteggi))
	for id := range punteggi {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		if punteggi[ids[i]].EPSS != punteggi[ids[j]].EPSS {
			return punteggi[ids[i]].EPSS > punteggi[ids[j]].EPSS
		}
		return ids[i] < ids[j]
	})
	for _, id := range ids {
		p := punteggi[id]
		righe = append(righe, map[string]any{
			"cve": id, "epss": p.EPSS, "percentile": p.Percentile, "date": p.Data,
			"over_threshold": siNo(p.EPSS >= o.soglia || (o.sogliaPerc > 0 && p.Percentile >= o.sogliaPerc)),
			"assets":         strings.Join(asset[id], ", "),
		})
	}
	enrich.Ordina(tutti)
	enrich.Ordina(toccati)
	return tutti, toccati, righe
}

// siNo evita i booleani nella tabella: la console li mostra come open/closed.
func siNo(b bool) string {
	if b {
		return "si"
	}
	return "no"
}

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
