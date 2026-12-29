package main

import (
	"sort"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

// gravitaDa traduce la gravita' di un template: "unknown" e i valori
// sconosciuti valgono info.
func gravitaDa(s string) plugincontract.Severity {
	g := plugincontract.Severity(strings.ToLower(strings.TrimSpace(s)))
	if g.Valid() {
		return g
	}
	return plugincontract.SeverityInfo
}

// riscontro accumula i risultati di uno stesso template e matcher: lo stesso
// template trovato su http e https, o su piu' percorsi, e' un finding solo.
type riscontro struct {
	r         Risultato
	gravita   plugincontract.Severity
	matchedAt map[string]bool
	estratti  map[string]bool
	porta     int
}

// cveTrovata accumula i template che dichiarano la stessa CVE.
type cveTrovata struct {
	gravita   plugincontract.Severity
	template  map[string]bool
	matchedAt map[string]bool
	cvss      float64
	vettore   string
	cwe       map[string]bool
	porta     int
	protocol  string
}

// chiave e' la Key di un finding web-vuln: l'id del template e, se c'e', il
// nome del matcher (o dell'estrattore) che ha dato riscontro. Non contiene
// la URL: un riscontro che passa da un percorso all'altro resta lo stesso.
func chiave(r Risultato) string {
	k := strings.TrimSpace(r.TemplateID)
	nome := strings.TrimSpace(r.MatcherName)
	if nome == "" {
		nome = strings.TrimSpace(r.ExtractorName)
	}
	if nome != "" {
		k += "/" + nome
	}
	return troncaTesto(k, 200)
}

// Finding traduce i risultati in finding web-vuln (uno per template e
// matcher) e, con conCVE, in finding cve (uno per CVE dichiarata). Ritorna
// anche le righe della tabella e l'elenco delle CVE, ordinati: l'elenco c'e'
// anche senza conCVE.
func Finding(b bersaglio, risultati []Risultato, conCVE, conEstratti bool) ([]plugincontract.Finding, []map[string]any, []string) {
	perChiave := map[string]*riscontro{}
	perCVE := map[string]*cveTrovata{}
	for _, r := range risultati {
		k := chiave(r)
		g := gravitaDa(r.Info.Severity)
		rc := perChiave[k]
		if rc == nil {
			rc = &riscontro{r: r, gravita: g, matchedAt: map[string]bool{}, estratti: map[string]bool{}}
			perChiave[k] = rc
		}
		if g.Rank() > rc.gravita.Rank() {
			rc.gravita = g
		}
		m := PulisciURL(r.MatchedAt)
		if m == "" {
			m = PulisciURL(r.Host)
		}
		if m != "" && len(rc.matchedAt) < maxMatchedAt {
			rc.matchedAt[m] = true
		}
		if rc.porta == 0 {
			rc.porta, _ = strconv.Atoi(r.Port)
		}
		if conEstratti {
			for _, e := range r.ExtractedResults {
				if len(rc.estratti) >= maxEstratti {
					break
				}
				rc.estratti[troncaTesto(e, maxTestoEstratto)] = true
			}
		}

		if r.Info.Classification == nil {
			continue
		}
		cl := r.Info.Classification
		for _, id := range cl.CVEID {
			id = strings.ToUpper(strings.TrimSpace(id))
			if !enrich.RegexCVE.MatchString(id) {
				continue
			}
			c := perCVE[id]
			if c == nil {
				c = &cveTrovata{gravita: g, template: map[string]bool{}, matchedAt: map[string]bool{}, cwe: map[string]bool{}}
				perCVE[id] = c
			}
			if g.Rank() > c.gravita.Rank() {
				c.gravita = g
			}
			c.template[r.TemplateID] = true
			if m != "" && len(c.matchedAt) < maxMatchedAt {
				c.matchedAt[m] = true
			}
			if float64(cl.CVSSScore) > c.cvss && cl.CVSSScore <= 10 {
				c.cvss = float64(cl.CVSSScore)
				c.vettore = troncaTesto(cl.CVSSMetrics, 200)
			}
			for _, w := range cl.CWEID {
				if w = strings.ToUpper(strings.TrimSpace(w)); strings.HasPrefix(w, "CWE-") && len(c.cwe) < 10 {
					c.cwe[w] = true
				}
			}
			if c.porta == 0 {
				c.porta, _ = strconv.Atoi(r.Port)
				c.protocol = "tcp"
			}
		}
	}

	var fs []plugincontract.Finding
	righe := make([]map[string]any, 0, len(perChiave))
	chiavi := make([]string, 0, len(perChiave))
	for k := range perChiave {
		chiavi = append(chiavi, k)
	}
	sort.Strings(chiavi)
	for _, k := range chiavi {
		rc := perChiave[k]
		f, riga := findingWeb(b, k, rc)
		if f.Normalize() {
			fs = append(fs, f)
		}
		righe = append(righe, riga)
	}
	// La tabella mostra prima i riscontri piu' gravi.
	sort.SliceStable(righe, func(i, j int) bool {
		return gravitaDa(righe[i]["severity"].(string)).Rank() > gravitaDa(righe[j]["severity"].(string)).Rank()
	})

	cves := make([]string, 0, len(perCVE))
	for id := range perCVE {
		cves = append(cves, id)
	}
	sort.Strings(cves)
	for _, id := range cves {
		if !conCVE {
			break
		}
		f := findingCVE(b, id, perCVE[id])
		if f.Normalize() {
			fs = append(fs, f)
		}
	}
	return fs, righe, cves
}
