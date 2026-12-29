// finding-correlate raggruppa i finding prodotti a monte in "issue" secondo
// regole di correlazione: più problemi sulla stessa porta, la stessa CVE su
// molti asset, catene di attacco (porta di database aperta + accesso senza
// autenticazione, certificato scaduto + HSTS assente, ...). Non scansiona
// nulla.
//
// Le regole incluse stanno in rules.json, scritte nello stesso DSL delle regole
// dell'utente (config rules): condizioni JSON su kind, key, asset, gravità,
// porta ed evidenze. Nessuna espressione viene valutata.
//
// Proprietà dei finding: il nodo emette solo finding NUOVI di kind
// "correlation", key "<regola>/<asset o CVE>", con le impronte dei membri in
// evidence.members. I membri non vengono riemessi: restano del nodo che li ha
// prodotti. La gravità è la massima dei membri; una catena può alzarla
// (severity, raise), mai abbassarla.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/findingkit"
)

type correlate struct{}

func (correlate) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "finding-correlate",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Riunisce in un'unica issue i finding collegati fra loro: più problemi sullo stesso servizio, la stessa CVE su molti host, combinazioni che formano una catena di attacco. Aiuta a vedere il problema vero invece di decine di righe. Regole incluse, più regole proprie in JSON.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "rules":{"type":"string","title":"Regole aggiuntive","format":"textarea","description":"Lista JSON di regole: name, title, scope (asset|port|cve|secret), all/any/none (condizioni su kind, key, asset, severity, min_severity, max_severity, port, evidence), min_kinds, min_assets, severity, raise. Una regola con il nome di una inclusa la sostituisce"},
    "disable":{"type":"array","items":{"type":"string"},"title":"Regole incluse da disattivare","description":"es. service-stack, cve-spread"},
    "cve_spread_min_assets":{"type":"integer","title":"Asset minimi per cve-spread","default":3,"minimum":2},
    "expected_inputs":{"type":"integer","title":"Ingressi attesi","default":1,"minimum":0,"maximum":3,"description":"Sotto questo numero di ingressi arrivati il nodo non emette findings (le correlation restano aperte)"}
  }
}`),
		Inputs: findingkit.Ingressi("Finding da correlare"),
		Outputs: []plugincontract.Port{
			{Name: "issues", Type: "issues", Description: "Le issue trovate, con regola, gravità e membri"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Un finding correlation per issue"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"severity", "rule", "asset", "members", "title"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Porta aperta e database senza autenticazione",
				Description: "nmap-scan su findings e db-exposure su findings_b: la regola inclusa db-exposed-unauth li riunisce in una issue critical per host. Con expected_inputs 2 la issue non si risolve se in un run uno dei due scanner non ha risposto.",
				Config:      json.RawMessage(`{"expected_inputs":2}`),
				Chain:       []string{"nmap-scan", "db-exposure", "finding-correlate", "alert", "notify"},
			},
			{
				Title:       "La stessa CVE su almeno 5 host",
				Description: "Una campagna su un inventario: cve-spread segnala una CVE solo quando compare su 5 host o più, e jira-ticket apre un ticket per la campagna invece che uno per host.",
				Config:      json.RawMessage(`{"cve_spread_min_assets":5}`),
				Chain:       []string{"csv", "nmap-scan", "cve-lookup", "collect", "finding-correlate", "jira-ticket"},
			},
			{
				Title:       "Regola propria: CVE con EPSS alto su un servizio esposto",
				Description: "Una regola scritta dall'operatore: sulla stessa porta, una porta aperta e una CVE con probabilità di sfruttamento (EPSS) almeno 0,5 diventano una issue critical. service-stack, troppo rumorosa qui, è disattivata.",
				Config:      json.RawMessage(`{"rules":"[{\"name\":\"epss-alto-esposto\",\"title\":\"CVE con EPSS alto su un servizio esposto\",\"scope\":\"port\",\"all\":[{\"kind\":\"open-port\"},{\"kind\":\"cve\",\"evidence\":{\"epss\":{\"gte\":0.5}}}],\"severity\":\"critical\",\"references\":[\"https://www.first.org/epss/\"]}]","disable":["service-stack"]}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "epss-score", "finding-correlate", "risk-score"},
			},
		},
		// none: raggruppa i finding in ingresso con le regole incluse, senza rete.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

var Plugin plugincontract.Plugin = correlate{}

func (correlate) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	regole, attesi, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	r := findingkit.Raccogli(in.Data, findingkit.PorteIngresso...)
	if len(r.Porte) == 0 {
		return plugincontract.Output{}, fmt.Errorf("nessun finding in ingresso: collega la porta findings a un nodo che li produce")
	}
	issues := Correla(regole, r.Finding)

	var fs []plugincontract.Finding
	lista := make([]any, 0, len(issues))
	righe := make([]map[string]any, 0, len(issues))
	for _, is := range issues {
		f := is.finding()
		if !f.Normalize() {
			continue
		}
		fs = append(fs, f)
		membri := make([]any, 0, min(len(is.Membri), maxMembriEvidenza))
		for i, m := range is.Membri {
			if i >= maxMembriEvidenza {
				break
			}
			membri = append(membri, map[string]any{
				"fingerprint": m.Fingerprint(), "asset": m.Asset, "kind": m.Kind, "key": m.Key,
				"severity": string(m.Severity), "title": m.Title,
			})
		}
		lista = append(lista, map[string]any{
			"rule": is.Regola.Name, "scope": is.Regola.Scope, "asset": f.Asset, "port": is.Porta,
			"key": f.Key, "fingerprint": f.Fingerprint(), "title": f.Title, "severity": string(f.Severity),
			"base_severity": string(is.Base), "members": membri, "member_count": len(is.Membri),
		})
		righe = append(righe, map[string]any{
			"severity": string(f.Severity), "rule": is.Regola.Name, "asset": f.Asset,
			"members": len(is.Membri), "title": f.Title,
		})
	}
	// Prima le più gravi; a parità, l'ordine di regola e di gruppo.
	ordine := make([]int, len(fs))
	for i := range ordine {
		ordine[i] = i
	}
	sort.SliceStable(ordine, func(a, b int) bool { return fs[ordine[a]].Severity.Rank() > fs[ordine[b]].Severity.Rank() })
	lista2 := make([]any, len(ordine))
	righe2 := make([]map[string]any, len(ordine))
	for i, j := range ordine {
		lista2[i], righe2[i] = lista[j], righe[j]
	}

	data := map[string]any{"issues": lista2}
	if findingkit.Completo(r, attesi) && r.Oltre == 0 {
		data[plugincontract.FindingsPort] = plugincontract.FindingsData(fs)
	} else {
		data["warning"] = fmt.Sprintf("arrivati %d ingressi su %d attesi (o finding oltre il limite): finding correlation non emessi", len(r.Porte), max(attesi, 1))
	}
	render, _ := json.Marshal(map[string]any{"rows": righe2})
	return plugincontract.Output{Data: data, Render: render}, nil
}

func main() { serve.Serve(Plugin) }
