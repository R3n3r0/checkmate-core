package main

import (
	"fmt"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

var gravitaTesto = map[string]plugincontract.Severity{
	"critical":    plugincontract.SeverityCritical,
	"high":        plugincontract.SeverityHigh,
	"important":   plugincontract.SeverityHigh,
	"moderate":    plugincontract.SeverityMedium,
	"medium":      plugincontract.SeverityMedium,
	"low":         plugincontract.SeverityLow,
	"negligible":  plugincontract.SeverityInfo,
	"unimportant": plugincontract.SeverityInfo,
}

// Gravita sceglie la gravita': prima quella dichiarata dal database (GHSA,
// Ubuntu, ...), sull'advisory o sul pacchetto; poi il CVSS v3 calcolato dal
// vettore; altrimenti medium. Ritorna anche da dove l'ha presa.
func Gravita(v *Vuln, p Pacchetto) (plugincontract.Severity, string, float64) {
	if v == nil {
		return plugincontract.SeverityMedium, "default", 0
	}
	if s, ok := gravitaTesto[strings.ToLower(stringa(v.DatabaseSpecific["severity"]))]; ok {
		return s, "database_specific", 0
	}
	for _, a := range v.Affected {
		if !strings.EqualFold(a.Package.Name, p.Nome) {
			continue
		}
		for _, m := range []map[string]any{a.EcosystemSpecific, a.DatabaseSpecific} {
			if s, ok := gravitaTesto[strings.ToLower(stringa(m["severity"]))]; ok {
				return s, "affected", 0
			}
		}
	}
	for _, s := range v.Severity {
		if s.Type != "CVSS_V3" {
			continue
		}
		if p, err := PunteggioCVSS3(s.Score); err == nil {
			return daPunteggio(p), "cvss_v3", p
		}
	}
	return plugincontract.SeverityMedium, "default", 0
}

func daPunteggio(p float64) plugincontract.Severity {
	switch {
	case p >= 9:
		return plugincontract.SeverityCritical
	case p >= 7:
		return plugincontract.SeverityHigh
	case p >= 4:
		return plugincontract.SeverityMedium
	case p > 0:
		return plugincontract.SeverityLow
	}
	return plugincontract.SeverityInfo
}

// corrette elenca le versioni "fixed" degli intervalli del pacchetto.
func corrette(v *Vuln, p Pacchetto) []string {
	var out []string
	for _, a := range v.Affected {
		if !strings.EqualFold(a.Package.Name, p.Nome) {
			continue
		}
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if f := e["fixed"]; f != "" && !contiene(out, f) {
					out = append(out, f)
				}
			}
		}
	}
	return out
}

func finding(p Pacchetto, id string, v *Vuln) (plugincontract.Finding, map[string]any) {
	sev, fonte, punteggio := Gravita(v, p)
	ev := map[string]any{
		"ecosystem": p.Ecosistema, "package": p.Nome, "version": p.Versione,
		"severity_source": fonte,
	}
	if punteggio > 0 {
		ev["cvss"] = punteggio
	}
	f := plugincontract.Finding{
		Asset: p.Asset, Kind: "package-vuln",
		Key:        p.Ecosistema + "/" + p.Nome + "/" + id,
		Severity:   sev,
		Title:      fmt.Sprintf("%s %s: %s", p.Nome, p.Versione, id),
		References: []string{"https://osv.dev/vulnerability/" + id},
		Evidence:   ev,
	}
	var sommario string
	var fix []string
	if v == nil {
		ev["details"] = false
	} else {
		sommario = tronca(v.Summary, 200)
		if sommario != "" {
			f.Title += " — " + sommario
		}
		dettaglio := strings.TrimSpace(v.Summary)
		if d := strings.TrimSpace(v.Details); d != "" && d != dettaglio {
			dettaglio = strings.TrimSpace(dettaglio + "\n\n" + d)
		}
		fix = corrette(v, p)
		if len(fix) > 0 {
			dettaglio = strings.TrimSpace(tronca(dettaglio, maxDettaglio) + "\n\nCorretta in: " + strings.Join(fix, ", "))
			ev["fixed"] = fix
		} else {
			dettaglio = tronca(dettaglio, maxDettaglio)
		}
		f.Detail = dettaglio
		if len(v.Aliases) > 0 {
			ev["aliases"] = v.Aliases
		}
		if v.Modified != "" {
			ev["modified"] = v.Modified
		}
		for _, s := range v.Severity {
			if strings.HasPrefix(s.Type, "CVSS_") {
				ev[strings.ToLower(s.Type)] = s.Score
			}
		}
		for _, r := range v.References {
			if len(f.References) > maxRiferimenti {
				break
			}
			if (strings.HasPrefix(r.URL, "https://") || strings.HasPrefix(r.URL, "http://")) && !contiene(f.References, r.URL) {
				f.References = append(f.References, r.URL)
			}
		}
	}
	riga := map[string]any{
		"asset": p.Asset, "ecosystem": p.Ecosistema, "name": p.Nome, "version": p.Versione,
		"id": id, "severity": string(sev), "fixed": strings.Join(fix, ", "), "summary": sommario,
	}
	if punteggio > 0 {
		riga["score"] = strconv.FormatFloat(punteggio, 'f', 1, 64)
	}
	return f, riga
}

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func tronca(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
