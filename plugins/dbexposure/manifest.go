package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type dbexposure struct{}

func (dbexposure) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "db-exposure",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Verifica se Redis, Memcached, Elasticsearch/OpenSearch, MongoDB, CouchDB, etcd, l'API di Docker e il kubelet di un host rispondono senza credenziali, usando solo comandi di lettura innocui. Non richiede strumenti esterni; emette finding db-exposure (critical o high se aperti).",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "host":{"type":"string","title":"Host","description":"IP o hostname. Vuoto = preso dal nodo a monte"},
    "host_path":{"type":"string","title":"Host dal dato","description":"Campo da cui leggerlo se in ingresso arriva un oggetto, es. host"},
    "services":{"type":"array","title":"Servizi","items":{"type":"string","enum":["redis","memcached","elasticsearch","mongodb","couchdb","etcd","docker","kubelet"]},"description":"Vuoto = tutti"},
    "ports":{"type":"object","title":"Porte","additionalProperties":{"type":"integer","minimum":1,"maximum":65535},"description":"Porta diversa dal default per un servizio, es. {\"redis\": 6380}"},
    "timeout_ms":{"type":"integer","title":"Timeout per sonda (ms)","default":5000,"minimum":1,"maximum":60000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "host", Type: plugincontract.TypeAny, Description: "Host da verificare (stringa o oggetto, vedi host_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "dbexposure", Description: "Esito di ogni sonda: stato, versione, dettagli"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Un finding per servizio rilevato: critical/high senza autenticazione, info se la chiede"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"service", "port", "status", "severity", "version", "detail"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Tutti i servizi di un server applicativo",
				Description: "Prova le otto sonde sulle porte di default di un solo host. Nella tabella vedi una riga per servizio con lo stato (exposed, auth, closed…); i servizi aperti diventano finding critical o high e finding-filter lascia passare solo quelli da notificare.",
				Config:      json.RawMessage(`{"host":"192.0.2.20"}`),
				Chain:       []string{"db-exposure", "finding-filter", "notify"},
			},
			{
				Title:       "Nodo Kubernetes: kubelet, etcd e Docker",
				Description: "Su un nodo del cluster interessano il kubelet, etcd (che contiene tutti i Secret) e l'API di Docker: un accesso anonimo equivale a prendere il controllo del nodo. risk-score li mette in cima e remediation-advisor propone i passi di correzione.",
				Config:      json.RawMessage(`{"host":"198.51.100.15","services":["kubelet","etcd","docker"],"timeout_ms":8000}`),
				Chain:       []string{"db-exposure", "risk-score", "remediation-advisor"},
			},
			{
				Title:       "Redis e MongoDB su porte non standard",
				Description: "Quando i database non stanno sulle porte di default: ports indica la porta di ciascun servizio, una sola per servizio. Le altre sonde non partono.",
				Config:      json.RawMessage(`{"host":"db.example.com","services":["redis","mongodb"],"ports":{"redis":6380,"mongodb":27018}}`),
				Chain:       []string{"db-exposure", "markdown-report"},
			},
			{
				Title:       "Cache e motori di ricerca esposti sui sottodomini",
				Description: "subdomain-enum manda i sottodomini uno alla volta e db-exposure prova Redis, Memcached ed Elasticsearch su ciascuno, con un timeout breve; collect raccoglie i finding per un report unico.",
				Config:      json.RawMessage(`{"services":["redis","memcached","elasticsearch"],"timeout_ms":3000}`),
				Chain:       []string{"subdomain-enum", "db-exposure", "collect", "markdown-report"},
			},
		},
		// net:public e net:private verso l'host della config o degli ingressi;
		// intrusive perché prova le porte di più servizi e manda comandi di
		// protocollo senza credenziali (INFO, listDatabases, API di Docker e del
		// kubelet), che restano nei log.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
	}
}

var Plugin plugincontract.Plugin = dbexposure{}

func main() { serve.Serve(Plugin) }
