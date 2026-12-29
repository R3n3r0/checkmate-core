package main

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

var nomiRischio = []string{"info", "low", "medium", "high"}

var gravita = map[int]plugincontract.Severity{
	0: plugincontract.SeverityInfo, 1: plugincontract.SeverityLow,
	2: plugincontract.SeverityMedium, 3: plugincontract.SeverityHigh,
}

var nomiConfidenza = map[int]string{0: "false-positive", 1: "low", 2: "medium", 3: "high", 4: "confirmed"}

// reIDZAP e' la forma di alertRef (10038, 10038-1) e di pluginid.
var reIDZAP = regexp.MustCompile(`^\d{1,7}(-\d{1,3})?$`)

// gruppo sono le istanze di una regola su un modello di path (o su tutti,
// con group_by alert).
type gruppo struct {
	id      string
	avviso  *avvisoGrez
	rischio int
	conf    int
	path    string
	perSito bool
	paths   map[string]bool
	istanze []map[string]any
	n       int
}

// Avvisi raggruppa le istanze per regola e modello di path, applica i
// filtri e produce righe e finding. L'asset e' l'origine del bersaglio.
func Avvisi(r *rapportoZAP, b bersaglio, imp impostazioni) esitoAvvisi {
	e := esitoAvvisi{PerRischio: map[string]int{}}
	gruppi := map[string]*gruppo{}
	totale := 0
	for _, s := range r.Siti {
		if !stessaOrigine(s.Nome, b) {
			if len(e.AltriSiti) < 10 {
				e.AltriSiti = append(e.AltriSiti, testo(s.Nome, 200))
			}
			continue
		}
		for i := range s.Avvisi {
			a := &s.Avvisi[i]
			rischio, err1 := strconv.Atoi(strings.TrimSpace(a.Rischio))
			conf, err2 := strconv.Atoi(strings.TrimSpace(a.Confidenza))
			if err1 != nil || err2 != nil || rischio < 0 || rischio > 3 {
				e.Scartati++
				continue
			}
			if conf == 0 || rischio < imp.minRischio || conf < imp.minConf {
				e.Scartati++
				continue
			}
			id := strings.TrimSpace(a.AlertRef)
			if !reIDZAP.MatchString(id) {
				id = strings.TrimSpace(a.PluginID)
			}
			if !reIDZAP.MatchString(id) {
				e.Scartati++
				continue
			}
			istanze := a.Istanze
			if len(istanze) == 0 {
				// Un avviso senza istanze vale per la radice.
				istanze = []istanzaGrez{{URI: b.origine + "/"}}
			}
			// Un avviso sistemico e' un finding per sito anche con group_by
			// path: un finding per pagina ripeterebbe lo stesso problema
			// centinaia di volte. Le sue istanze, gia' limitate da ZAP a
			// limiteSistemico, non contano nel tetto di maxAvvisi.
			perSito := imp.perAlert || a.Sistemico
			for _, ist := range istanze {
				if !a.Sistemico {
					totale++
					if totale > maxAvvisi {
						e.Troncato = true
						break
					}
				}
				p := ModelloPath(ist.URI)
				chiave := id + "\x00" + p
				if perSito {
					chiave = id
				}
				g := gruppi[chiave]
				if g == nil {
					g = &gruppo{id: id, avviso: a, rischio: rischio, conf: conf, path: p, perSito: perSito, paths: map[string]bool{}}
					gruppi[chiave] = g
				}
				g.n++
				g.paths[p] = true
				if conf > g.conf {
					g.conf = conf
				}
				if len(g.istanze) < maxIstanzeEvidence {
					m := map[string]any{"method": testo(ist.Metodo, 10), "url": senzaQuery(ist.URI)}
					if ist.Parametro != "" {
						m["param"] = testo(ist.Parametro, 100)
					}
					if imp.cfg.ConEvidenza && ist.Evidenza != "" {
						m["evidence"] = testo(ist.Evidenza, 200)
					}
					g.istanze = append(g.istanze, m)
				}
			}
		}
	}
	chiavi := make([]string, 0, len(gruppi))
	for k := range gruppi {
		chiavi = append(chiavi, k)
	}
	sort.Strings(chiavi)
	for _, k := range chiavi {
		g := gruppi[k]
		a := g.avviso
		nome := testo(a.Alert, 200)
		if nome == "" {
			nome = testo(a.Nome, 200)
		}
		paths := make([]string, 0, len(g.paths))
		for p := range g.paths {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		key := g.id + g.path
		path := g.path
		if g.perSito {
			key = g.id + "/*"
			path = strconv.Itoa(len(paths)) + " path"
		}
		e.PerRischio[nomiRischio[g.rischio]]++
		e.Righe = append(e.Righe, map[string]any{
			"risk": nomiRischio[g.rischio], "confidence": nomiConfidenza[g.conf], "alert": nome,
			"plugin_id": g.id, "path": path, "instances": g.n,
		})
		ev := map[string]any{
			"alert": nome, "plugin_id": testo(a.PluginID, 10), "alert_ref": g.id,
			"risk": nomiRischio[g.rischio], "confidence": nomiConfidenza[g.conf],
			"instances": g.istanze, "count": g.n, "source": "zap-baseline",
		}
		if g.perSito {
			ev["paths"] = limita(paths, 100)
		} else {
			ev["path_template"] = g.path
		}
		if a.Sistemico {
			ev["systemic"] = true
		}
		if c := strings.TrimSpace(a.CWE); c != "" && c != "-1" && c != "0" {
			ev["cwe"] = "CWE-" + testo(c, 10)
		}
		if w := strings.TrimSpace(a.WASC); w != "" && w != "-1" && w != "0" {
			ev["wasc"] = testo(w, 10)
		}
		if s := testoHTML(a.Soluzione, 1000); s != "" {
			ev["solution"] = s
		}
		if rif := riferimenti(a.Riferimenti); len(rif) > 0 {
			ev["references"] = rif
		}
		titolo := nome
		switch {
		case a.Sistemico:
			titolo = fmt.Sprintf("%s su %d pagine", nome, len(paths))
		case !g.perSito:
			titolo = nome + " su " + g.path
		}
		f := plugincontract.Finding{
			Asset: b.origine, Kind: kind, Key: key, Severity: gravita[g.rischio],
			Title: titolo, Detail: testoHTML(a.Descrizione, 2000), Evidence: ev,
		}
		if f.Normalize() {
			e.Finding = append(e.Finding, f)
		}
	}
	return e
}
