package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

func (dnsbl) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "dnsbl-check",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Controlla se IP e domini compaiono nelle liste pubbliche di spam e abuso consultate via DNS (Spamhaus, SpamCop, Barracuda o altre a scelta). Utile per server di posta e IP esposti; non richiede chiavi né strumenti esterni. Emette finding reputation.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "ip_lists":{"type":"array","items":{"type":"string"},"title":"Liste per gli IP","description":"Default zen.spamhaus.org, bl.spamcop.net, b.barracudacentral.org. Massimo 20"},
    "domain_lists":{"type":"array","items":{"type":"string"},"title":"Liste per i domini","description":"Default dbl.spamhaus.org. Massimo 20"},
    "resolve_hostnames":{"type":"boolean","title":"Controlla anche gli IP dei nomi","default":false,"description":"Per gli asset che sono nomi, risolve fino a 4 IP e li controlla sulle liste di IP"},
    "max_assets":{"type":"integer","title":"Massimo asset","default":100,"minimum":1,"maximum":1000},
    "concurrency":{"type":"integer","title":"Query in parallelo","default":8,"minimum":1,"maximum":32},
    "query_timeout_ms":{"type":"integer","title":"Timeout per query (ms)","default":3000,"minimum":1,"maximum":10000},
    "timeout_ms":{"type":"integer","title":"Timeout complessivo (ms)","default":120000,"minimum":1,"maximum":120000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: enrich.PortaAsset, Type: plugincontract.TypeAny, Description: "IP o domini: stringa, lista, oggetti con host/ip/domain, result di nmap-scan"},
			{Name: enrich.PortaFindings, Type: plugincontract.TypeFindings, Description: "Finding da cui prendere gli asset; passano a valle invariati"},
		},
		Outputs: []plugincontract.Port{
			{Name: enrich.PortaFindings, Type: plugincontract.TypeFindings, Description: "Finding in ingresso piu' i finding reputation. Assente se una query e' fallita o rifiutata"},
			{Name: enrich.PortaToccati, Type: plugincontract.TypeFindings, Description: "Solo i finding reputation"},
			{Name: enrich.PortaNonControllati, Type: plugincontract.TypeFindings, Description: "I finding in ingresso invariati, quando il controllo e' incompleto"},
			{Name: enrich.PortaRisultato, Type: plugincontract.TypeAny, Description: "Una riga per asset, IP e lista"},
			{Name: enrich.PortaSommario, Type: plugincontract.TypeAny, Description: "Conteggi, liste, avvisi"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"asset", "query", "list", "status", "codes", "severity"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Reputazione dei server di posta",
				Description: "Un csv con una colonna host elenca i server di posta per nome: ogni nome viene risolto e i suoi IP controllati su Spamhaus ZEN e SpamCop. Un IP elencato apre un finding reputation, che sulla porta matched fa partire alert e notify.",
				Config:      json.RawMessage(`{"ip_lists":["zen.spamhaus.org","bl.spamcop.net"],"domain_lists":[],"resolve_hostnames":true}`),
				Chain:       []string{"csv", "dnsbl-check", "notify"},
			},
			{
				Title:       "Sottodomini nelle liste di phishing e malware",
				Description: "Per ogni sottodominio trovato interroga solo la Spamhaus DBL, la lista dei domini usati per spam, phishing, malware o C&C di botnet. Nella tabella vedi una riga per nome, con il significato del codice quando è elencato.",
				Config:      json.RawMessage(`{"ip_lists":[],"domain_lists":["dbl.spamhaus.org"]}`),
				Chain:       []string{"subdomain-enum", "dnsbl-check", "notify"},
			},
			{
				Title:       "Reputazione degli host di una scansione",
				Description: "Prende gli host dai finding di una scansione e li controlla sulle liste di default, con meno query in parallelo e più tempo per ciascuna. I finding della scansione passano invariati, con in più i reputation, verso il report.",
				Config:      json.RawMessage(`{"concurrency":4,"query_timeout_ms":5000}`),
				Chain:       []string{"nmap-scan", "dnsbl-check", "markdown-report"},
			},
		},
		// net:public: query DNS alle zone delle liste di reputazione, dal
		// resolver di sistema attraverso netguard. Nessuna connessione verso gli
		// asset.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic},
	}
}
