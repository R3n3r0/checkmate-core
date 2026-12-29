package main

import (
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

// gruppo sono i finding d'origine di una CVE su un asset.
type gruppo struct {
	Asset  string
	CVE    string
	Membri []plugincontract.Finding
}

// Raggruppa divide i finding con CVE per (asset, CVE), nell'ordine
// dell'asset e della CVE. Un finding con piu' CVE (scanner-vuln,
// vendor-advisory) entra in ognuna. I finding ssvc in ingresso, propri o di
// un altro nodo, si ignorano: contarli darebbe due volte la stessa CVE.
func Raggruppa(fs []plugincontract.Finding) ([]*gruppo, []string, int) {
	indice := map[string]*gruppo{}
	var gruppi []*gruppo
	visteCVE := map[string]bool{}
	var cves []string
	senza := 0
	for _, f := range fs {
		if f.Kind == KindSSVC {
			continue
		}
		ids := enrich.CVEsDi(f)
		if len(ids) == 0 {
			senza++
			continue
		}
		for _, c := range ids {
			k := strings.ToLower(f.Asset) + "\x00" + c
			g := indice[k]
			if g == nil {
				g = &gruppo{Asset: f.Asset, CVE: c}
				indice[k] = g
				gruppi = append(gruppi, g)
			}
			g.Membri = append(g.Membri, f)
			if !visteCVE[c] {
				visteCVE[c] = true
				cves = append(cves, c)
			}
		}
	}
	sort.SliceStable(gruppi, func(i, j int) bool {
		if a, b := strings.ToLower(gruppi[i].Asset), strings.ToLower(gruppi[j].Asset); a != b {
			return a < b
		}
		return gruppi[i].CVE < gruppi[j].CVE
	})
	sort.Strings(cves)
	return gruppi, cves, senza
}
