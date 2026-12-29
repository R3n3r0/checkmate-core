// banner-grab si collega alle porte TCP di un host e legge il banner che il
// servizio manda da se' (SSH, SMTP, FTP, POP3, IMAP, l'handshake di MySQL).
// Sulle porte di tipo HTTP, se il servizio tace, manda una sola richiesta
// innocua, HEAD /, e legge la risposta. Sulle altre porte non manda nulla.
//
// Dal banner ricava servizio, prodotto e versione, e li mette nell'uscita
// services nella forma che cve-lookup accetta (host, port, protocol, product,
// version): port-scan → banner-grab → cve-lookup funziona senza nmap.
//
// Le porte arrivano dalla configurazione o dal nodo a monte: il result di
// port-scan (host, open), quello di nmap-scan (host, services), o una lista
// di porte. Ogni connessione passa da netguard.
package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type bannergrab struct{}

func (bannergrab) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "banner-grab",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Si collega alle porte TCP di un host e legge il messaggio con cui il servizio si presenta (SSH, SMTP, FTP, POP3, IMAP, MySQL, Redis, HTTP), ricavandone prodotto e versione da passare a cve-lookup anche senza nmap. Non richiede strumenti esterni; emette finding service-banner.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "host":{"type":"string","title":"Host","description":"IP o hostname. Vuoto = preso dal nodo a monte (result di port-scan o nmap-scan, o una stringa)"},
    "host_path":{"type":"string","title":"Host dal dato","description":"Campo da cui leggerlo se in ingresso arriva un oggetto diverso dal result di port-scan/nmap-scan"},
    "ports":{"type":"array","title":"Porte","items":{"type":"integer","minimum":1,"maximum":65535},"maxItems":100,"description":"Vuoto = le porte aperte del nodo a monte"},
    "http_ports":{"type":"array","title":"Porte HTTP","items":{"type":"integer","minimum":1,"maximum":65535},"maxItems":100,"description":"Porte su cui mandare HEAD / se il servizio tace. Vuoto = 80, 8080, 8000 e simili"},
    "timeout_ms":{"type":"integer","title":"Timeout di connessione (ms)","default":3000,"minimum":1,"maximum":10000},
    "wait_ms":{"type":"integer","title":"Attesa del banner (ms)","default":2000,"minimum":1,"maximum":5000},
    "concurrency":{"type":"integer","title":"Porte in parallelo","default":8,"minimum":1,"maximum":32}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "target", Type: plugincontract.TypeAny, Description: "result di port-scan o nmap-scan, lista di porte, oppure l'host"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "bannerresult", Description: "host, stato di ogni porta, servizi riconosciuti"},
			{Name: "services", Type: plugincontract.TypeAny, Description: "Una riga per porta con banner: host, port, protocol, service, product, version, banner. Accettata da cve-lookup"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Un finding service-banner per porta con banner"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"port", "state", "service", "product", "version", "banner"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Banner delle porte trovate da port-scan",
				Description: "Collegato al result di port-scan, interroga solo le porte risultate aperte. La tabella mostra per porta stato, servizio, prodotto, versione e banner; l'uscita services va a cve-lookup, che cerca le CVE dei prodotti riconosciuti.",
				Config:      json.RawMessage(`{"concurrency":16}`),
				Chain:       []string{"port-scan", "banner-grab", "cve-lookup", "finding-filter", "notify"},
			},
			{
				Title:       "Servizi di posta e database di un host",
				Description: "Senza scansione a monte: indichi host e porte a mano. Utile per sorvegliare la versione dichiarata da server SSH, posta, MySQL e Redis; ogni banner diventa un finding service-banner, che cambia quando cambia la versione.",
				Config:      json.RawMessage(`{"host":"192.0.2.30","ports":[21,22,25,110,143,3306,6379]}`),
				Chain:       []string{"banner-grab", "markdown-report"},
			},
			{
				Title:       "Server web su una porta fuori elenco",
				Description: "Un'applicazione web in chiaro sulla porta 10080 non è tra le porte HTTP predefinite: elencandola in http_ports, se il servizio tace parte una sola richiesta HEAD / e il prodotto si legge dall'header Server.",
				Config:      json.RawMessage(`{"host":"198.51.100.12","ports":[22,10080],"http_ports":[10080],"wait_ms":1000}`),
				Chain:       []string{"banner-grab", "cve-lookup", "markdown-report"},
			},
		},
		// net:public e net:private: TCP verso l'host della config o del nodo a
		// monte; intrusive perché con ports apre fino a 100 porte, come una
		// scansione, anche se a ciascuna manda al più HEAD /.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
	}
}

func main() { serve.Serve(bannergrab{}) }
