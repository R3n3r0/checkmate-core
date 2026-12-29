package main

import (
	"encoding/json"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// URL di crt.sh. EnvURLCrtSh la sostituisce ed esiste per i test.
const (
	urlCrtSh    = "https://crt.sh/"
	EnvURLCrtSh = "SUBDOMAINS_CRTSH_URL"
)

const (
	maxRisultatiDefault = 500
	// maxRisultatiMassimo coincide con il limite di iterazioni dell'engine.
	maxRisultatiMassimo = 1000
	concorrenzaDefault  = 10
	concorrenzaMassima  = 50
	timeoutDefault      = 60 * time.Second
	timeoutMassimo      = 2 * time.Minute
	timeoutRisoluzione  = 5 * time.Second
	maxIndirizziPerNome = 16
	// maxRispostaCrtSh: per un dominio grande crt.sh restituisce decine di
	// MiB. Oltre il tetto si tiene cio' che si e' letto e lo si segnala.
	maxRispostaCrtSh = 32 << 20
)

type config struct {
	Domain     string `json:"domain"`
	DomainPath string `json:"domain_path"`
	// Resolve risolve ogni nome trovato; i nomi che non risolvono restano,
	// con resolved=false.
	Resolve bool `json:"resolve"`
	// Concurrency limita le risoluzioni in parallelo. Default 10, massimo 50.
	Concurrency int `json:"concurrency"`
	// MaxResults limita i nomi. Default 500, massimo 1000.
	MaxResults int `json:"max_results"`
	// ExcludeExpired ignora i certificati scaduti.
	ExcludeExpired bool `json:"exclude_expired"`
	// Iterate (default true) manda i nomi uno alla volta ai nodi a valle.
	Iterate *bool `json:"iterate"`
	// TimeoutMs limita l'intera esecuzione. Default 60000, massimo 120000.
	TimeoutMs int `json:"timeout_ms"`
}

type subdomains struct{}

func (subdomains) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "subdomain-enum",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Trova i sottodomini di un dominio nei certificati pubblici registrati nei log di Certificate Transparency (servizio crt.sh), senza mandare traffico al bersaglio; non serve una chiave. I nodi a valle girano una volta per nome. Emette un finding subdomain per nome.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "domain":{"type":"string","title":"Dominio","description":"es. example.com. Vuoto = preso dal nodo a monte"},
    "domain_path":{"type":"string","title":"Dominio dal dato","description":"Campo da cui leggerlo se in ingresso arriva un oggetto"},
    "resolve":{"type":"boolean","title":"Risolvi i nomi","default":false},
    "concurrency":{"type":"integer","title":"Risoluzioni in parallelo","default":10,"minimum":1,"maximum":50},
    "max_results":{"type":"integer","title":"Massimo sottodomini","default":500,"minimum":1,"maximum":1000},
    "exclude_expired":{"type":"boolean","title":"Ignora i certificati scaduti","default":false},
    "iterate":{"type":"boolean","title":"Un giro per sottodominio","default":true,"description":"Se attivo i nodi a valle ricevono un nome alla volta sulla porta subdomain; se spento ricevono le liste intere"},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":60000,"minimum":1,"maximum":120000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "domain", Type: plugincontract.TypeAny, Description: "Dominio (stringa o oggetto, vedi domain_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "subdomain", Type: "host", Description: "Un sottodominio per giro (con iterate attivo)"},
			{Name: "subdomains", Type: plugincontract.TypeAny, Description: "Tutti i sottodomini, con indirizzi e certificati", Discovery: true},
			{Name: "count", Type: "number", Description: "Numero di sottodomini"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Un finding info per sottodominio"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"name", "resolved", "addresses", "certificates", "last_not_after"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Nuovi sottodomini da tenere d'occhio",
				Description: "Elenco dei nomi con un certificato ancora valido, passato a valle tutto insieme. Ogni nome è un finding subdomain di gravità info: confrontato con il run precedente, un sottodominio mai visto compare come finding nuovo. Il report li riassume.",
				Config:      json.RawMessage(`{"domain":"example.com","exclude_expired":true,"iterate":false}`),
				Chain:       []string{"subdomain-enum", "markdown-report"},
			},
			{
				Title:       "Certificati TLS di ogni sottodominio",
				Description: "Ogni nome trovato va da solo a tls-check, che ne controlla certificato, scadenza e versioni TLS; collect raccoglie i risultati di tutti i giri per un report unico. Fino a 200 nomi.",
				Config:      json.RawMessage(`{"domain":"example.com","exclude_expired":true,"max_results":200}`),
				Chain:       []string{"subdomain-enum", "tls-check", "collect", "markdown-report"},
			},
			{
				Title:       "Porte e servizi dei sottodomini",
				Description: "Con la risoluzione attiva la tabella dice quali nomi esistono ancora nel DNS e con quali indirizzi; ogni nome passa poi a nmap-scan e cve-lookup. Limitato a 100 nomi, perché ogni giro è una scansione.",
				Config:      json.RawMessage(`{"domain":"example.com","resolve":true,"concurrency":20,"max_results":100}`),
				Chain:       []string{"subdomain-enum", "nmap-scan", "cve-lookup", "collect", "markdown-report"},
			},
		},
		// net:public: interroga solo crt.sh e risolve i nomi trovati col resolver
		// di sistema, senza traffico verso il bersaglio.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic},
	}
}
