package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

type riskScore struct{}

func (riskScore) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "risk-score",
		Version:     "0.2.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Dà un punteggio di rischio a ogni finding e a ogni host combinando gravità, sfruttamento noto (KEV, EPSS, exploit pubblici), esposizione e importanza dell'host (config o pagina Asset). Serve a decidere cosa sistemare prima. Produce la lista in ordine di priorità e un finding di rischio per host.",
		// Calcola i punteggi dagli ingressi e dai metadati degli host che l'host
		// passa (solo quelli degli ingressi), senza rete.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "asset_criticality":{"type":"object","title":"Criticità degli asset","additionalProperties":{"type":"number","minimum":0,"maximum":100},"description":"Asset o glob → peso, es. {\"*.prod.example.com\": 3, \"10.0.0.5\": 5}. Vince il pattern più specifico"},
    "default_criticality":{"type":"number","title":"Criticità di default","default":1,"minimum":0,"maximum":100},
    "use_asset_meta":{"type":"boolean","title":"Usa la criticità della pagina Asset","default":true,"description":"Per gli host senza un pattern in asset_criticality"},
    "asset_meta_weights":{"type":"object","title":"Pesi delle criticità della pagina Asset","description":"Default low 0.5, medium 1, high 2, critical 3"},
    "severity_weights":{"type":"object","title":"Pesi delle gravità","description":"Default info 0, low 1, medium 4, high 7, critical 10"},
    "kev_factor":{"type":"number","title":"Fattore KEV","default":2,"minimum":1,"maximum":10},
    "exploit_factor":{"type":"number","title":"Fattore exploit pubblico","default":1.5,"minimum":1,"maximum":10,"description":"Per le CVE con exploit pubblico (exploit-intel) che non sono nel KEV"},
    "exposure_open_port":{"type":"number","title":"Fattore porta aperta","default":1.5,"minimum":1,"maximum":10},
    "exposure_internet":{"type":"number","title":"Fattore esposizione Internet","default":2,"minimum":1,"maximum":10},
    "thresholds":{"type":"object","title":"Soglie del punteggio d'asset","description":"Default low 1, medium 4, high 10, critical 30"},
    "expected_inputs":{"type":"integer","title":"Ingressi attesi","default":1,"minimum":0,"maximum":3,"description":"Sotto questo numero di ingressi arrivati il nodo non emette findings (i finding risk restano aperti)"},
    "top":{"type":"integer","title":"Righe di prioritized","default":1000,"minimum":1,"maximum":10000}
  }
}`),
		Inputs: findingkit.Ingressi("Finding da valutare"),
		// Proprietario e criticità degli host dalla pagina Asset.
		Context: []string{plugincontract.ContextAssetMeta},
		Outputs: []plugincontract.Port{
			{Name: "prioritized", Type: "prioritized", Description: "Finding in ordine di punteggio, con i fattori e la spiegazione"},
			{Name: "assets", Type: "riskassets", Description: "Tabella per asset: punteggio, gravità, numero di finding"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Un finding risk/asset-score per asset"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"score", "severity", "asset", "kind", "key", "explanation"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Priorità con KEV ed EPSS",
				Description: "Le CVE arricchite da kev-check, epss-score ed exploit-intel pesano di più se sfruttate davvero o se esiste un exploit pubblico. Le prime 100 voci di prioritized vanno a remediation-advisor, che ne fa un piano ordinato.",
				Config:      json.RawMessage(`{"top":100}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "kev-check", "epss-score", "exploit-intel", "risk-score", "remediation-advisor"},
			},
			{
				Title:       "Produzione più importante del laboratorio",
				Description: "A parità di problema, un host di produzione vale tre volte uno qualunque e uno di laboratorio la metà. Vince il pattern più specifico; gli host senza voce valgono 1.",
				Config:      json.RawMessage(`{"asset_criticality":{"*.prod.example.com":3,"192.0.2.*":2,"*.lab.example.com":0.5},"default_criticality":1}`),
				Chain:       []string{"csv", "nmap-scan", "collect", "risk-score", "notify"},
			},
			{
				Title:       "Criticità dalla pagina Asset",
				Description: "Nessun pattern in config: la criticità viene da quella che l'operatore (o asset-meta-sync da una CMDB) ha dato agli host nella pagina Asset. Un host critical pesa 4, uno low la metà; gli host senza criticità valgono 1.",
				Config:      json.RawMessage(`{"asset_meta_weights":{"low":0.5,"medium":1,"high":2,"critical":4}}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "kev-check", "risk-score", "jira-ticket"},
			},
			{
				Title:       "Due rami di scansione e soglie più severe",
				Description: "Rete su findings e TLS su findings_b: con expected_inputs 2 i finding di rischio escono solo quando entrambi i rami hanno risposto. Le soglie più basse fanno arrivare prima un host a high e critical.",
				Config:      json.RawMessage(`{"expected_inputs":2,"thresholds":{"low":1,"medium":4,"high":8,"critical":20}}`),
				Chain:       []string{"nmap-scan", "tls-check", "risk-score", "jira-ticket"},
			},
		},
	}
}
