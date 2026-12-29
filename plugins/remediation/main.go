// remediation-advisor trasforma i finding prodotti a monte in un piano di
// rimedio: per ogni finding sceglie una voce della base di conoscenza
// incorporata (kb.json: passi in italiano, sforzo, riferimenti), raggruppa le
// azioni per asset e le ordina per impatto e sforzo, con i quick win prima.
// Non scansiona nulla.
//
// Proprietà dei finding: il nodo NON emette finding. Un piano non è
// un'osservazione su un asset: è una vista sui finding di altri nodi. Se ne
// emettesse, ogni cambio della base di conoscenza o dell'ordinamento
// produrrebbe eventi "nuovo"/"risolto" che non corrispondono a nulla
// sull'asset, e i finding a monte, se riemessi, passerebbero a questo nodo.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/findingkit"
)

//go:embed kb.json
var kbJSON []byte

type remediation struct{}

func (remediation) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "remediation-advisor",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Trasforma i finding in un piano di rimedio in italiano: per ogni host le azioni da fare, con passi concreti, sforzo stimato e riferimenti, mettendo prima le correzioni rapide e importanti. Usa una base di conoscenza inclusa, estendibile con voci proprie. Non crea finding.",
		// Trasforma i finding con la base di conoscenza inclusa, senza rete.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "min_severity":{"type":"string","title":"Gravità minima","enum":["info","low","medium","high","critical"],"default":"low"},
    "kb":{"type":"string","title":"Voci aggiuntive","format":"textarea","description":"Lista JSON di voci {id, kind, key, title, steps, effort, references}. Un id uguale sostituisce la voce inclusa"}
  }
}`),
		Inputs: findingkit.Ingressi("Finding da trattare"),
		Outputs: []plugincontract.Port{
			{Name: "plan", Type: "plan", Description: "Azioni per asset e in ordine di priorità, con passi, sforzo e riferimenti"},
			{Name: "report", Type: "report", Description: "Il piano come testo"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"group", "impact", "effort", "asset", "title", "findings"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Piano d'azione dalle priorità di rischio",
				Description: "risk-score ordina i finding per punteggio; remediation-advisor ne ricava le azioni dalla gravità medium in su e notify manda il piano come testo a chi deve intervenire.",
				Config:      json.RawMessage(`{"min_severity":"medium"}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "risk-score", "remediation-advisor", "notify"},
			},
			{
				Title:       "Procedura interna al posto di quella inclusa",
				Description: "Una voce con lo stesso id di quella inclusa (open-port-telnet) la sostituisce: il piano riporta i passi della procedura aziendale e il link alla wiki interna.",
				Config:      json.RawMessage(`{"kb":"[{\"id\":\"open-port-telnet\",\"kind\":\"open-port\",\"key\":[\"tcp/23\"],\"title\":\"Disattivare Telnet (procedura interna)\",\"steps\":[\"Aprire una change nel sistema ITSM, categoria rete.\",\"Disattivare il servizio Telnet e chiudere la porta 23 sul firewall.\",\"Allegare alla change l'esito di port-scan successivo.\"],\"effort\":\"low\",\"references\":[\"https://wiki.example.com/sicurezza/telnet\"]}]"}`),
				Chain:       []string{"port-scan", "remediation-advisor", "notify"},
			},
			{
				Title:       "Piano completo, anche i dettagli",
				Description: "Da tls-check e http-headers dello stesso sito, su due ingressi: con min_severity info il piano comprende anche le migliorie minori, utile prima di una messa in produzione.",
				Config:      json.RawMessage(`{"min_severity":"info"}`),
				Chain:       []string{"tls-check", "http-headers", "remediation-advisor", "notify"},
			},
		},
	}
}

func (remediation) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	p, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	r := findingkit.Raccogli(in.Data, findingkit.PorteIngresso...)
	if len(r.Porte) == 0 {
		return plugincontract.Output{}, fmt.Errorf("nessun finding in ingresso: collega la porta findings a un nodo che li produce")
	}
	pi := Pianifica(p, r.Finding)

	// Per asset: gli asset in ordine della loro prima azione nel piano.
	var ordineAsset []string
	perAsset := map[string][]any{}
	impattoAsset := map[string]plugincontract.Severity{}
	priorita := make([]any, 0, len(pi.Azioni))
	conteggi := map[string]int{gruppoQuickWin: 0, gruppoMajor: 0, gruppoPlanned: 0, gruppoFillIn: 0}
	righe := make([]map[string]any, 0, len(pi.Azioni))
	for _, a := range pi.Azioni {
		if _, ok := perAsset[a.Asset]; !ok {
			ordineAsset = append(ordineAsset, a.Asset)
			impattoAsset[a.Asset] = plugincontract.SeverityInfo
		}
		perAsset[a.Asset] = append(perAsset[a.Asset], mappaAzione(a, false))
		impattoAsset[a.Asset] = findingkit.Massima(impattoAsset[a.Asset], a.Impatto)
		priorita = append(priorita, mappaAzione(a, true))
		conteggi[a.Gruppo]++
		righe = append(righe, map[string]any{
			"group": a.Gruppo, "impact": string(a.Impatto), "effort": a.Voce.Effort,
			"asset": a.Asset, "title": a.Voce.Title, "findings": len(a.Finding),
		})
	}
	sort.SliceStable(ordineAsset, func(i, j int) bool {
		return impattoAsset[ordineAsset[i]].Rank() > impattoAsset[ordineAsset[j]].Rank()
	})
	byAsset := make([]any, 0, len(ordineAsset))
	for _, h := range ordineAsset {
		byAsset = append(byAsset, map[string]any{"asset": h, "max_impact": string(impattoAsset[h]), "actions": perAsset[h]})
	}
	senza := make([]any, 0, len(pi.SenzaVoce))
	for _, f := range pi.SenzaVoce {
		senza = append(senza, map[string]any{
			"fingerprint": f.Fingerprint(), "asset": f.Asset, "kind": f.Kind, "key": f.Key,
			"severity": string(f.Severity), "title": f.Title, "detail": f.Detail,
		})
	}
	plan := map[string]any{
		"by_asset": byAsset, "by_priority": priorita, "groups": conteggi,
		"without_kb": senza, "below_min_severity": pi.SottoSoglia,
	}
	data := map[string]any{"plan": plan, "report": testo(pi, conteggi)}
	render, _ := json.Marshal(map[string]any{"rows": righe})
	return plugincontract.Output{Data: data, Render: render}, nil
}

var Plugin plugincontract.Plugin = remediation{}

func main() { serve.Serve(Plugin) }
