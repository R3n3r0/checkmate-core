package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
)

func (mdreport) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "markdown-report",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Trasforma una lista di finding in un report leggibile, in Markdown o testo semplice: riepilogo per gravità, i problemi più gravi e il dettaglio per host. Si mette prima di notify o di una chiamata HTTP per mandare un report unico. Non contatta nessun servizio.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "format":{"type":"string","title":"Formato","enum":["markdown","text"],"default":"markdown"},
    "title":{"type":"string","title":"Titolo","description":"Vuoto = Report dei finding"},
    "min_severity":{"type":"string","title":"Gravita' minima","enum":["info","low","medium","high","critical"],"default":"info"},
    "top_n":{"type":"integer","title":"Finding piu' gravi da mostrare","default":10,"minimum":-1,"maximum":100,"description":"-1 = nessuna sezione"},
    "group_by_asset":{"type":"boolean","title":"Raggruppa per asset","default":true},
    "max_assets":{"type":"integer","title":"Massimo asset","default":50,"maximum":500},
    "max_per_asset":{"type":"integer","title":"Massimo finding per asset","default":20,"maximum":200},
    "include_detail":{"type":"boolean","title":"Includi il dettaglio","default":false}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "findings", Type: plugincontract.TypeFindings, Description: "Lista di finding (anche da collect)", Required: true},
		},
		Outputs: []plugincontract.Port{
			{Name: "report", Type: "report", Description: "Il report, in Markdown o testo"},
			{Name: "summary", Type: plugincontract.TypeAny, Description: "Conteggi per gravita' e asset"},
		},
		UI: plugincontract.ResultUI{Type: "text"},
		Examples: []plugincontract.Example{
			{
				Title:       "Report settimanale per email",
				Description: "Tutti gli host di un inventario: collect riunisce i finding di ogni giro e markdown-report ne fa un unico report, dalla gravità low in su, che notify manda per email.",
				Config:      json.RawMessage(`{"title":"Report settimanale delle vulnerabilità","min_severity":"low"}`),
				Chain:       []string{"csv", "nmap-scan", "collect", "markdown-report", "notify"},
			},
			{
				Title:       "Solo i problemi gravi, in testo semplice",
				Description: "Per una chat che non mostra il Markdown: i 5 finding high e critical più gravi, senza il dettaglio per host.",
				Config:      json.RawMessage(`{"format":"text","min_severity":"high","top_n":5,"group_by_asset":false}`),
				Chain:       []string{"port-scan", "markdown-report", "notify"},
			},
			{
				Title:       "Report completo per l'audit",
				Description: "Molti sottodomini e tutti i finding, con il dettaglio di ognuno: fino a 200 host e 50 finding per host, inviato a un archivio documentale con http.",
				Config:      json.RawMessage(`{"title":"Esposizione TLS dei sottodomini","include_detail":true,"max_assets":200,"max_per_asset":50}`),
				Chain:       []string{"subdomain-enum", "tls-check", "collect", "markdown-report", "http"},
			},
		},
		// none: compone il testo del report dai finding in ingresso; a mandarlo
		// pensa notify o http a valle.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}
