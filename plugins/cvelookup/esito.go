package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

var gravita = map[string]plugincontract.Severity{
	"critical": plugincontract.SeverityCritical,
	"high":     plugincontract.SeverityHigh,
	"medium":   plugincontract.SeverityMedium,
	"low":      plugincontract.SeverityLow,
	"none":     plugincontract.SeverityInfo,
}

func finding(c cveNVD, cpe string, o obiettivo) (plugincontract.Finding, map[string]any) {
	sev := plugincontract.SeverityMedium // senza CVSS (in analisi): prudenza
	punteggio := "senza CVSS"
	ev := map[string]any{"cpe": cpe}
	var score any
	if m, ok := c.sceltaCVSS(); ok {
		if s, ok := gravita[m.Gravita]; ok {
			sev = s
		}
		punteggio = strconv.FormatFloat(m.Punteggio, 'f', 1, 64)
		score = m.Punteggio
		ev["cvss"] = m.Punteggio
		ev["cvss_version"] = m.Versione
		ev["cvss_vector"] = m.Vettore
	}
	if c.Published != "" {
		ev["published"] = c.Published
	}
	if c.VulnStatus != "" {
		ev["vuln_status"] = c.VulnStatus
	}
	if w := c.cwe(); len(w) > 0 {
		ev["cwe"] = w
	}
	prodotto := strings.TrimSpace(o.Prodotto + " " + o.Versione)
	rif := []string{"https://nvd.nist.gov/vuln/detail/" + c.ID}
	for _, r := range c.References {
		if len(rif) > maxRiferimenti {
			break
		}
		if (strings.HasPrefix(r.URL, "https://") || strings.HasPrefix(r.URL, "http://")) && !contiene(rif, r.URL) {
			rif = append(rif, r.URL)
		}
	}
	f := plugincontract.Finding{
		Asset: o.Asset, Kind: "cve", Key: c.ID, Severity: sev,
		Title:  fmt.Sprintf("%s: %s (%s)", prodotto, c.ID, punteggio),
		Detail: tronca(c.descrizione(), maxDettaglio),
		Port:   o.Porta, Protocol: o.Protocollo,
		Evidence: ev, References: rif,
	}
	riga := map[string]any{
		"asset": o.Asset, "port": o.Porta, "protocol": o.Protocollo,
		"product": o.Prodotto, "version": o.Versione, "cve": c.ID,
		"severity": string(sev), "score": score, "cpe": cpe,
	}
	return f, riga
}

// deduplica toglie i doppioni (asset, CVE, porta): lo stesso servizio puo'
// arrivare con piu' CPE che riportano la stessa CVE.
func deduplica(fs []plugincontract.Finding, righe []map[string]any) ([]plugincontract.Finding, []map[string]any) {
	visti := map[string]bool{}
	var f2 []plugincontract.Finding
	var r2 []map[string]any
	for i, f := range fs {
		k := fmt.Sprintf("%s\x00%s\x00%d", strings.ToLower(f.Asset), f.Key, f.Port)
		if visti[k] {
			continue
		}
		visti[k] = true
		f2 = append(f2, f)
		r2 = append(r2, righe[i])
	}
	// Prima le piu' gravi, poi per CVE: e' l'ordine utile nella tabella.
	idx := make([]int, len(f2))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool {
		fa, fb := f2[idx[a]], f2[idx[b]]
		if fa.Severity.Rank() != fb.Severity.Rank() {
			return fa.Severity.Rank() > fb.Severity.Rank()
		}
		return fa.Key < fb.Key
	})
	f3 := make([]plugincontract.Finding, len(f2))
	r3 := make([]map[string]any, len(r2))
	for i, j := range idx {
		f3[i], r3[i] = f2[j], r2[j]
	}
	if r3 == nil {
		r3 = []map[string]any{}
	}
	return f3, r3
}

func tronca(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
