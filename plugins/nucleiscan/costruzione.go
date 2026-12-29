package main

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

// PulisciURL toglie da una URL credenziali, query e frammento: matched-at
// riporta spesso il payload nella query, e la query del bersaglio puo'
// contenere un token. Un valore che non e' una URL (host:porta dei template
// di rete) resta com'e', se non contiene una "@" che potrebbe essere una
// credenziale.
func PulisciURL(s string) string {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return "(URL non mostrata)"
		}
		u.User = nil
		u.RawQuery = ""
		u.ForceQuery = false
		u.Fragment = ""
		u.RawFragment = ""
		return troncaTesto(u.String(), 300)
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	return troncaTesto(s, 300)
}

func findingWeb(b bersaglio, k string, rc *riscontro) (plugincontract.Finding, map[string]any) {
	r := rc.r
	nome := strings.TrimSpace(r.Info.Name)
	if nome == "" {
		nome = r.TemplateID
	}
	matcher := strings.TrimSpace(r.MatcherName)
	if matcher == "" {
		matcher = strings.TrimSpace(r.ExtractorName)
	}
	titolo := nome
	if matcher != "" {
		titolo += " (" + matcher + ")"
	}
	titolo = troncaTesto(titolo, 200)

	matched := ordinate(rc.matchedAt)
	ev := map[string]any{
		"template_id":   r.TemplateID,
		"template_name": troncaTesto(nome, 200),
		"matched_at":    matched,
	}
	if matcher != "" {
		ev["matcher_name"] = matcher
	}
	if r.Type != "" {
		ev["type"] = r.Type
	}
	if s := strings.ToLower(strings.TrimSpace(r.Info.Severity)); s != "" && s != string(rc.gravita) {
		ev["template_severity"] = s
	}
	if len(r.Info.Tags) > 0 {
		ev["tags"] = primi(r.Info.Tags, 20)
	}
	var cveRiga []string
	if cl := r.Info.Classification; cl != nil {
		for _, id := range cl.CVEID {
			if id = strings.ToUpper(strings.TrimSpace(id)); enrich.RegexCVE.MatchString(id) && !contiene(cveRiga, id) {
				cveRiga = append(cveRiga, id)
			}
		}
		if len(cveRiga) > 0 {
			ev["cve"] = cveRiga
		}
		var cwe []string
		for _, w := range cl.CWEID {
			if w = strings.ToUpper(strings.TrimSpace(w)); strings.HasPrefix(w, "CWE-") && !contiene(cwe, w) {
				cwe = append(cwe, w)
			}
		}
		if len(cwe) > 0 {
			ev["cwe"] = primi(cwe, 10)
		}
		if s := float64(cl.CVSSScore); s > 0 && s <= 10 {
			ev["cvss"] = s
			if cl.CVSSMetrics != "" {
				ev["cvss_vector"] = troncaTesto(cl.CVSSMetrics, 200)
			}
		}
	}
	if len(rc.estratti) > 0 {
		ev["extracted"] = ordinate(rc.estratti)
	}

	dettaglio := strings.TrimSpace(r.Info.Description)
	if rem := strings.TrimSpace(r.Info.Remediation); rem != "" {
		dettaglio = strings.TrimSpace(dettaglio + "\n\nRimedio: " + rem)
	}

	f := plugincontract.Finding{
		Asset: b.asset, Kind: "web-vuln", Key: k, Severity: rc.gravita,
		Title:      titolo,
		Detail:     troncaTesto(dettaglio, maxDettaglio),
		Evidence:   ev,
		References: riferimenti(r.Info.Reference, cveRiga),
	}
	if rc.porta > 0 && rc.porta < 65536 {
		f.Port, f.Protocol = rc.porta, "tcp"
	}
	primo := ""
	if len(matched) > 0 {
		primo = matched[0]
	}
	riga := map[string]any{
		"severity": string(rc.gravita), "template_id": r.TemplateID, "name": troncaTesto(nome, 200),
		"matcher": matcher, "matched_at": primo, "cve": strings.Join(cveRiga, ","),
		"asset": b.asset, "key": k,
	}
	return f, riga
}

// findingCVE costruisce il finding cve nella forma di cve-lookup e
// shodan-host: asset = l'host, key = l'id della CVE. Sullo stesso host le tre
// fonti danno lo stesso finding, e kev-check ed epss-score lo arricchiscono.
func findingCVE(b bersaglio, id string, c *cveTrovata) plugincontract.Finding {
	template := ordinate(c.template)
	ev := map[string]any{
		"nuclei": map[string]any{
			"templates":  template,
			"matched_at": ordinate(c.matchedAt),
			"verified":   true,
		},
	}
	punteggio := "senza CVSS"
	if c.cvss > 0 {
		ev["cvss"] = c.cvss
		punteggio = "CVSS " + strconv.FormatFloat(c.cvss, 'f', 1, 64)
		if c.vettore != "" {
			ev["cvss_vector"] = c.vettore
		}
	}
	if len(c.cwe) > 0 {
		ev["cwe"] = ordinate(c.cwe)
	}
	f := plugincontract.Finding{
		Asset: b.host, Kind: "cve", Key: id, Severity: c.gravita,
		Title:      fmt.Sprintf("%s: %s confermata da nuclei (%s)", b.host, id, punteggio),
		Detail:     "Il template nuclei " + strings.Join(template, ", ") + " ha avuto riscontro sul servizio: la vulnerabilità è stata verificata con una richiesta, non dedotta dalla versione. Il dettaglio è nel finding web-vuln dello stesso template.",
		Evidence:   ev,
		References: []string{"https://nvd.nist.gov/vuln/detail/" + id},
	}
	if c.porta > 0 && c.porta < 65536 {
		f.Port, f.Protocol = c.porta, c.protocol
	}
	return f
}

// riferimenti tiene i link http/https del template, senza doppioni, con NVD
// per ogni CVE in testa.
func riferimenti(ref []string, cve []string) []string {
	var out []string
	for _, id := range cve {
		out = append(out, "https://nvd.nist.gov/vuln/detail/"+id)
	}
	for _, r := range ref {
		r = strings.TrimSpace(r)
		if len(out) >= maxRiferimenti {
			break
		}
		if (strings.HasPrefix(r, "https://") || strings.HasPrefix(r, "http://")) && len(r) <= 500 && !contiene(out, r) {
			out = append(out, r)
		}
	}
	return out
}

func primi(l []string, n int) []string {
	if len(l) > n {
		return append([]string{}, l[:n]...)
	}
	return append([]string{}, l...)
}
