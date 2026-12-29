// epss-score arricchisce i finding CVE arrivati da monte con l'EPSS di FIRST
// (Exploit Prediction Scoring System): la probabilita' stimata che la CVE
// venga sfruttata nei prossimi 30 giorni, e il suo percentile. Le CVE con
// EPSS pari o oltre la soglia (default 0.5) salgono ad almeno la gravita'
// configurata (default high); le altre ricevono solo l'evidence.
//
// L'API (https://api.first.org/data/v1/epss) si interroga a blocchi di 100
// CVE. Tutti i finding in ingresso passano a valle, con la stessa impronta;
// se anche un solo blocco fallisce l'uscita findings manca e i finding
// escono invariati su "unchecked" (vedi plugins/enrich).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/enrich"
)

type epss struct{}

func (epss) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "epss-score",
		Version:     "0.2.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Aggiunge alle CVE dei finding in ingresso il punteggio EPSS di FIRST: la probabilità che vengano sfruttate nei prossimi 30 giorni. Oltre la soglia la gravità sale (default high). Da mettere dopo cve-lookup o kev-check. Nessuna chiave; passa a valle tutti i finding.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "threshold":{"type":"number","title":"Soglia EPSS","default":0.5,"minimum":0,"maximum":1,"description":"EPSS pari o oltre la soglia: gravita' almeno quella indicata sotto"},
    "percentile_threshold":{"type":"number","title":"Soglia di percentile","minimum":0,"maximum":1,"description":"Facoltativa: anche un percentile pari o oltre questa soglia alza la gravita'. Vuoto = non usata"},
    "severity":{"type":"string","title":"Gravita' oltre soglia","enum":["critical","high","medium","low"],"default":"high"},
    "max_cves":{"type":"integer","title":"Massimo CVE per esecuzione","default":1000,"minimum":1,"maximum":5000},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":120000,"minimum":1,"maximum":120000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: enrich.PortaFindings, Type: plugincontract.TypeFindings, Description: "Finding da arricchire (cve-lookup, kev-check, shodan-host, osv-lookup)", Required: true},
		},
		Outputs: []plugincontract.Port{
			{Name: enrich.PortaFindings, Type: plugincontract.TypeFindings, Description: "Tutti i finding in ingresso, le CVE con l'EPSS in evidence. Assente se l'API non ha risposto"},
			{Name: enrich.PortaToccati, Type: plugincontract.TypeFindings, Description: "Solo le CVE oltre soglia"},
			{Name: enrich.PortaNonControllati, Type: plugincontract.TypeFindings, Description: "I finding in ingresso invariati, quando l'API non ha risposto"},
			{Name: enrich.PortaRisultato, Type: plugincontract.TypeAny, Description: "Una riga per CVE con il punteggio"},
			{Name: enrich.PortaSommario, Type: plugincontract.TypeAny, Description: "Conteggi, richieste, avvisi"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"cve", "epss", "percentile", "date", "over_threshold", "assets"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Probabilità di sfruttamento delle CVE trovate",
				Description: "Dopo cve-lookup e kev-check: ogni CVE riceve EPSS e percentile in evidence, e quelle con EPSS da 0.5 in su salgono ad almeno high. Nella tabella vedi una riga per CVE, dalla più probabile.",
				Config:      json.RawMessage(`{}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "kev-check", "epss-score", "markdown-report"},
			},
			{
				Title:       "Soglia prudente con il percentile",
				Description: "Per un perimetro esposto a Internet: alza a high anche le CVE con EPSS da 0.1 in su o nel 95° percentile, cioè fra il 5% più probabile di tutte le CVE. Più finding urgenti, meno sorprese.",
				Config:      json.RawMessage(`{"threshold":0.1,"percentile_threshold":0.95,"severity":"high"}`),
				Chain:       []string{"shodan-host", "epss-score", "finding-filter", "notify"},
			},
			{
				Title:       "Solo le CVE più probabili verso i ticket",
				Description: "Con una soglia alta e gravità critical, la porta matched porta solo le CVE con EPSS da 0.7 in su: collegata a jira-ticket apre un issue solo per quelle, mentre findings prosegue con la lista completa.",
				Config:      json.RawMessage(`{"threshold":0.7,"severity":"critical"}`),
				Chain:       []string{"cve-lookup", "epss-score", "jira-ticket"},
			},
		},
		// net:public verso l'API EPSS di FIRST, a host fisso, senza chiave.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic},
	}
}

func (epss) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	o, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	ing, err := enrich.LeggiFindings(in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if !ing.Presente {
		return plugincontract.Output{}, fmt.Errorf("nessun finding in ingresso: collega l'uscita findings di cve-lookup o di un altro plugin")
	}
	base, err := enrich.BaseURL(EnvURLEPSS, urlEPSS)
	if err != nil {
		return plugincontract.Output{}, err
	}

	// CVE distinte, in ordine.
	visti := map[string]bool{}
	var cves []string
	for _, f := range ing.Findings {
		for _, id := range enrich.CVEsDi(f) {
			if !visti[id] {
				visti[id] = true
				cves = append(cves, id)
			}
		}
	}
	sort.Strings(cves)
	if len(cves) > o.maxCVE {
		return plugincontract.Output{}, fmt.Errorf("%d CVE distinte in ingresso, oltre max_cves (%d)", len(cves), o.maxCVE)
	}

	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	punteggi, richieste, err := Interroga(ctx, base, cves)
	sommario := map[string]any{
		"input": len(ing.Findings), "discarded": ing.Scartati, "cves": len(cves),
		"requests": richieste, "threshold": o.soglia, "source_ok": err == nil,
	}
	dati := map[string]any{enrich.PortaSommario: sommario}
	if err != nil {
		sommario["warnings"] = []string{err.Error()}
		dati[enrich.PortaRisultato] = []map[string]any{}
		enrich.Emetti(dati, ing, nil, nil, true, false)
		return plugincontract.Output{Data: dati, Render: enrich.Render(nil)}, nil
	}

	tutti, toccati, righe := Arricchisci(ing.Findings, punteggi, o)
	sommario["scored"] = len(punteggi)
	sommario["matched"] = len(toccati)
	dati[enrich.PortaRisultato] = righe
	enrich.Emetti(dati, ing, tutti, toccati, true, true)
	return plugincontract.Output{Data: dati, Render: enrich.Render(righe)}, nil
}

func main() { serve.Serve(epss{}) }
