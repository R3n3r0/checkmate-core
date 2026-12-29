// cvelookup cerca su NVD (API CVE 2.0) le vulnerabilita' note dei servizi
// rilevati a monte, tipicamente da nmap-scan: per ogni CPE con una versione
// precisa chiede le CVE e ne fa finding, con la gravita' del CVSS.
//
// nmap scrive i CPE nel formato 2.2 ("cpe:/a:openbsd:openssh:8.2p1"), NVD
// vuole il 2.3: la conversione e' in cpe.go. Le righe senza CPE ma con
// prodotto e versione passano da una tabella corta di prodotti noti.
//
// La chiave API, facoltativa, si indica per NOME di variabile d'ambiente
// (api_key_env), che l'operatore deve elencare in PLUGIN_ENV_ALLOW: la config
// del nodo finisce in chiaro nel database e nello storico dei run.
//
// Le richieste passano da netguard e rispettano i limiti di NVD con un
// limitatore condiviso fra le esecuzioni del processo.
package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type cvelookup struct{}

func (cvelookup) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "cve-lookup",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Cerca nel database NVD le vulnerabilità note (CVE) dei servizi trovati da nmap-scan, in base a prodotto e versione (CPE), o di CPE indicati a mano. Gravità dal punteggio CVSS. Non richiede strumenti esterni; la chiave API NVD è facoltativa. Emette finding cve.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "host":{"type":"string","title":"Asset","description":"Host da attribuire ai finding quando il dato in ingresso non lo contiene"},
    "cpes":{"type":"array","items":{"type":"string"},"title":"CPE aggiuntivi","description":"es. cpe:/a:openbsd:openssh:8.2p1 o cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*"},
    "match":{"type":"string","title":"Corrispondenza","enum":["cpe_name","virtual"],"default":"cpe_name","description":"cpe_name: preciso, tiene conto degli intervalli di versione. virtual: piu' largo, anche per CPE fuori dal dizionario"},
    "max_cpes":{"type":"integer","title":"Massimo CPE per esecuzione","default":20,"minimum":1,"maximum":100},
    "results_per_cpe":{"type":"integer","title":"Massimo CVE per CPE","default":200,"minimum":1,"maximum":2000},
    "api_key_env":{"type":"string","title":"Chiave API da variabile d'ambiente","description":"Nome della variabile, es. NVD_API_KEY. Va elencata in PLUGIN_ENV_ALLOW"},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":120000,"minimum":1,"maximum":120000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "services", Type: plugincontract.TypeAny, Description: "result o services di nmap-scan, oppure una lista di CPE"},
		},
		Outputs: []plugincontract.Port{
			{Name: "cves", Type: plugincontract.TypeAny, Description: "Una riga per CVE e servizio"},
			{Name: "summary", Type: plugincontract.TypeAny, Description: "CPE interrogati, saltati e avvisi"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Una CVE per servizio"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"asset", "port", "product", "version", "cve", "severity", "score"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "CVE dei servizi trovati da nmap",
				Description: "Collega l'uscita result di nmap-scan (con il rilevamento delle versioni): per ogni servizio con prodotto e versione noti cerca le CVE su NVD. Nella tabella vedi una riga per CVE e servizio, dalla più grave; kev-check ed epss-score aggiungono poi sfruttamento attivo e probabilità.",
				Config:      json.RawMessage(`{"max_cpes":20}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "kev-check", "epss-score", "markdown-report"},
			},
			{
				Title:       "Molti servizi con la chiave API NVD",
				Description: "Senza chiave NVD ammette circa 5 richieste ogni 30 secondi, e 20 CPE occupano già tutto il timeout. Con la chiave (variabile NVD_API_KEY, da elencare in PLUGIN_ENV_ALLOW) il limite sale a 50 e puoi interrogare fino a 100 CPE per esecuzione.",
				Config:      json.RawMessage(`{"api_key_env":"NVD_API_KEY","max_cpes":100,"results_per_cpe":500}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "finding-filter", "notify"},
			},
			{
				Title:       "CVE di prodotti indicati a mano",
				Description: "Senza nodi a monte: indichi l'asset e i CPE dei prodotti che conosci (formato 2.2 di nmap o 2.3 di NVD). Utile per un server che non puoi scansionare o per verificare una versione prima di installarla.",
				Config:      json.RawMessage(`{"host":"192.0.2.20","cpes":["cpe:/a:openbsd:openssh:8.2p1","cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*"]}`),
				Chain:       []string{"cve-lookup", "kev-check", "markdown-report"},
			},
			{
				Title:       "Corrispondenza larga per CPE fuori dizionario",
				Description: "Quando nmap riporta vendor o prodotto in una forma diversa dal dizionario NVD e la ricerca precisa torna vuota (o con avvisi 404 nel summary), match virtual allarga la ricerca. Trova più CVE, ma anche più falsi positivi: conviene filtrarle prima di notificarle.",
				Config:      json.RawMessage(`{"match":"virtual","max_cpes":10}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "finding-filter", "markdown-report"},
			},
		},
		// net:public verso l'API di NVD, a host fisso; secrets per api_key_env,
		// facoltativa.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectSecrets},
	}
}

func main() { serve.Serve(cvelookup{}) }
