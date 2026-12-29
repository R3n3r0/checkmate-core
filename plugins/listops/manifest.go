package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
)

func (listops) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "list-ops",
		Version:     "0.2.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Lavora su una lista intera in un colpo solo: tiene gli elementi che rispettano una condizione (anche epss >= 0.5 o severity >= high), prende solo alcuni campi, toglie i doppioni, ordina, inverte, taglia o conta. Serve a ridurre o riordinare una lista prima di split, di un report o di un altro nodo.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "op":{"type":"string","title":"Operazione","enum":["where","select","dedup","sort","reverse","slice","count"]},
    "path":{"type":"string","title":"Percorso della lista","description":"Vuoto = il dato in ingresso e' gia' la lista"},
    "key":{"type":"string","title":"Campo","description":"Per where, dedup e sort su liste di oggetti"},
    "cmp":{"type":"string","title":"Condizione (where)","enum":["exists","not_empty","equals","contains","gt","gte","lt","lte"],"default":"not_empty","description":"gt >, gte >=, lt <, lte <= confrontano numeri, o gravità per rango"},
    "value":{"type":"string","title":"Valore di confronto (where)","description":"Per gt, gte, lt e lte un numero (es. 0.5) o una gravità (es. high)"},
    "fields":{"type":"object","title":"Colonne (select)","description":"nome in uscita -> percorso, es. {\"host\":\"name\",\"ver\":\"version\"}"},
    "from":{"type":"integer","title":"Da (slice)","default":0},
    "to":{"type":"integer","title":"A (slice)","description":"0 = fino alla fine"},
    "desc":{"type":"boolean","title":"Ordine decrescente","default":false,"description":"sort ordina per numero se i valori sono numeri, per rango se sono gravità, altrimenti come testo"}
  },
  "required":["op"]
}`),
		Inputs:  []plugincontract.Port{{Name: "in", Type: plugincontract.TypeAny, Description: "Lista da elaborare", Required: true}},
		Outputs: []plugincontract.Port{{Name: "out", Type: plugincontract.TypeAny, Description: "Risultato"}},
		UI:      plugincontract.ResultUI{Type: "json"},
		Examples: []plugincontract.Example{
			{
				Title:       "Solo i servizi con una versione nota",
				Description: "Dai services di nmap-scan tiene le righe con version non vuota: cve-lookup cerca le CVE solo dove c'è qualcosa da confrontare.",
				Config:      json.RawMessage(`{"op":"where","key":"version","cmp":"not_empty"}`),
				Chain:       []string{"nmap-scan", "list-ops", "cve-lookup", "risk-score"},
			},
			{
				Title:       "Solo i nomi dei sottodomini",
				Description: "Da subdomains di subdomain-enum (iterate spento), una lista di oggetti con name, addresses e certificati, ricava [\"www.example.com\", \"api.example.com\"]: split ne fa un giro per nome.",
				Config:      json.RawMessage(`{"op":"select","fields":{"host":"name"}}`),
				Chain:       []string{"subdomain-enum", "list-ops", "split", "tls-check", "collect"},
			},
			{
				Title:       "Togliere gli host ripetuti",
				Description: "Un inventario letto con csv in modo table può avere lo stesso host su più righe: dedup sul campo host ne tiene la prima, così ogni host viene scansionato una volta.",
				Config:      json.RawMessage(`{"op":"dedup","key":"host"}`),
				Chain:       []string{"csv", "list-ops", "split", "port-scan"},
			},
			{
				Title:       "Al massimo 20 host per esecuzione",
				Description: "slice da 0 a 20 tiene i primi venti elementi di una lista lunga, per esempio quella di una CMDB, e limita la durata del run.",
				Config:      json.RawMessage(`{"op":"slice","from":0,"to":20}`),
				Chain:       []string{"http", "list-ops", "split", "nmap-scan", "collect"},
			},
			{
				Title:       "Solo le CVE probabili da sfruttare",
				Description: "Dopo epss-score ogni finding CVE ha evidence.epss.epss fra 0 e 1: where con gte 0.5 tiene quelli con almeno il 50% di probabilità di sfruttamento nei prossimi 30 giorni, e solo quelli diventano ticket.",
				Config:      json.RawMessage(`{"op":"where","key":"evidence.epss.epss","cmp":"gte","value":"0.5"}`),
				Chain:       []string{"cve-lookup", "epss-score", "list-ops", "jira-ticket"},
			},
			{
				Title:       "Solo i cambiamenti gravi da finding-events",
				Description: "Su new di finding-events tiene i finding con severity almeno high: la gravità si confronta per rango (info < low < medium < high < critical), quindi passano high e critical.",
				Config:      json.RawMessage(`{"op":"where","key":"severity","cmp":"gte","value":"high"}`),
				Chain:       []string{"nmap-scan", "finding-events", "list-ops", "notify"},
			},
			{
				Title:       "Prima i rischi più alti",
				Description: "I prioritized di risk-score ordinati per score decrescente: il confronto è numerico, quindi 15.75 viene prima di 9 (come testo verrebbe dopo). Con slice a valle si tengono i primi dieci.",
				Config:      json.RawMessage(`{"op":"sort","key":"score","desc":true}`),
				Chain:       []string{"cve-lookup", "risk-score", "list-ops", "markdown-report"},
			},
		},
		// none: filtra, ordina e taglia la lista in ingresso in memoria, senza rete.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}
