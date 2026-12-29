// subdomain-takeover cerca i sottodomini esposti a takeover: un record CNAME
// che punta a un servizio esterno (bucket S3, GitHub Pages, Heroku, Azure,
// Shopify...) da cui la risorsa e' stata tolta. Chiunque crei presso quel
// servizio una risorsa con lo stesso nome prende il controllo del sottodominio.
//
// Il controllo e' solo osservazione: si risolve la catena CNAME con query DNS
// e, se il target appartiene a un servizio noto e risolve, si fa UNA GET alla
// radice del sottodominio per cercare la pagina che il servizio mostra per un
// nome non assegnato. Non si crea, non si registra e non si rivendica nulla.
//
// Il catalogo dei servizi (fingerprints.json) e' incorporato nel plugin.
// Le query DNS e la GET passano da netguard.
package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type config struct {
	// Hosts sono i nomi da controllare. Vuoto = dal dato in ingresso.
	Hosts []string `json:"hosts"`
	// HostPath estrae i nomi da un oggetto in ingresso.
	HostPath string `json:"host_path"`
	// Resolver e' l'IP (con porta facoltativa) del resolver ricorsivo. Vuoto
	// = il primo nameserver di /etc/resolv.conf.
	Resolver string `json:"resolver"`
	// Scheme della GET di conferma: http (default) o https.
	Scheme string `json:"scheme"`
	// HTTPCheck (default true) abilita la GET di conferma; spento resta solo
	// il rilevamento via DNS.
	HTTPCheck *bool `json:"http_check"`
	// Concurrency: nomi controllati in parallelo. Default 10, massimo 50.
	Concurrency int `json:"concurrency"`
	// MaxHosts: nomi per esecuzione. Default 500, massimo 1000.
	MaxHosts int `json:"max_hosts"`
	// TimeoutMs limita l'intera esecuzione. Default 120000, massimo 600000.
	TimeoutMs int `json:"timeout_ms"`
}

const (
	kindTakeover = "subdomain-takeover"
	// keyOrfano e' la Key di un CNAME che porta a un NXDOMAIN fuori dal
	// catalogo; per i servizi del catalogo la Key e' l'id del servizio.
	keyOrfano = "dangling-cname"

	concorrenzaDefault = 10
	concorrenzaMassima = 50
	maxHostDefault     = 500
	maxHostMassimo     = 1000
	timeoutDefault     = 2 * time.Minute
	timeoutMassimo     = 10 * time.Minute
	timeoutQuery       = 5 * time.Second
	timeoutHTTP        = 10 * time.Second
	maxCorpo           = 64 << 10
	maxHeader          = 32 << 10
	// maxProfondita limita la discesa negli oggetti in ingresso.
	maxProfondita = 6
	userAgent     = "checkmate-subdomain-takeover/0.1"
)

// percorsoResolvConf e' sostituibile nei test.
var percorsoResolvConf = "/etc/resolv.conf"

// portaHTTP e' la porta della GET di conferma per schema: i test la puntano
// al server httptest.
var portaHTTP = map[string]string{"http": "80", "https": "443"}

type subtakeover struct{}

func (subtakeover) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "subdomain-takeover",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Sottodomini esposti a takeover: segue i CNAME e riconosce i record orfani verso S3, GitHub Pages, Heroku, Azure, Shopify, Fastly, Netlify e altri servizi, con NXDOMAIN o con una sola GET di conferma. Non rivendica nulla; emette finding subdomain-takeover.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "hosts":{"type":"array","title":"Nomi","items":{"type":"string"},"description":"Sottodomini da controllare, es. shop.example.com. Vuoto = presi dal nodo a monte (un nome, una lista o l'uscita subdomains di subdomain-enum)"},
    "host_path":{"type":"string","title":"Nomi dal dato","description":"Campo da cui leggerli se in ingresso arriva un oggetto"},
    "resolver":{"type":"string","title":"Resolver DNS","description":"IP del resolver ricorsivo, porta facoltativa (es. 1.1.1.1 o 9.9.9.9:53). Vuoto = quello di sistema"},
    "scheme":{"type":"string","title":"Schema della GET di conferma","enum":["http","https"],"default":"http"},
    "http_check":{"type":"boolean","title":"GET di conferma","default":true,"description":"Se spento si usa solo il DNS: i servizi riconoscibili solo dalla pagina non vengono confermati"},
    "concurrency":{"type":"integer","title":"Nomi in parallelo","default":10,"minimum":1,"maximum":50},
    "max_hosts":{"type":"integer","title":"Massimo nomi","default":500,"minimum":1,"maximum":1000},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":120000,"minimum":1,"maximum":600000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "hosts", Type: plugincontract.TypeAny, Description: "Un nome, una lista di nomi o l'uscita subdomains di subdomain-enum"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "takeoverresult", Description: "Esito per nome, con la catena CNAME"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding subdomain-takeover, uno per nome vulnerabile"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"host", "cname", "service", "outcome", "severity", "detail"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Takeover su tutti i sottodomini trovati nei certificati",
				Description: "subdomain-enum passa l'elenco intero (iterate spento) sulla porta subdomains; il plugin controlla fino a 500 nomi, 20 alla volta. Un finding high è un sottodominio che chiunque può rivendicare oggi: va tolto il record DNS.",
				Config:      json.RawMessage(`{"concurrency":20,"max_hosts":500}`),
				Chain:       []string{"subdomain-enum", "subdomain-takeover", "notify"},
			},
			{
				Title:       "Nomi noti con un resolver scelto",
				Description: "Una lista fissa di sottodomini che puntano a servizi esterni, risolti con un resolver pubblico invece di quello di sistema. jira-ticket apre un ticket per ogni record orfano.",
				Config:      json.RawMessage(`{"hosts":["shop.example.com","docs.example.com","status.example.com"],"resolver":"9.9.9.9"}`),
				Chain:       []string{"subdomain-takeover", "jira-ticket"},
			},
			{
				Title:       "Solo DNS, senza contattare i servizi",
				Description: "Con http_check spento il plugin manda solo query DNS: riconosce i CNAME verso nomi inesistenti (Azure, Elastic Beanstalk e ogni NXDOMAIN), ma non i servizi che si confermano solo dalla pagina, come S3 o GitHub Pages.",
				Config:      json.RawMessage(`{"hosts":["app.example.com","cdn.example.com"],"http_check":false}`),
				Chain:       []string{"subdomain-takeover", "risk-score", "markdown-report"},
			},
		},
		// net:public e net:private: DNS verso il resolver della config, che può
		// essere interno, e una GET di conferma verso il nome. Non rivendica
		// nulla, quindi niente intrusive.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate},
	}
}

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if len(raw) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return cfg, fmt.Errorf("config non valida: %w", err)
		}
	}
	if cfg.Concurrency == 0 {
		cfg.Concurrency = concorrenzaDefault
	}
	if cfg.Concurrency < 1 || cfg.Concurrency > concorrenzaMassima {
		return cfg, fmt.Errorf("concurrency %d fuori scala (1-%d)", cfg.Concurrency, concorrenzaMassima)
	}
	if cfg.MaxHosts == 0 {
		cfg.MaxHosts = maxHostDefault
	}
	if cfg.MaxHosts < 1 || cfg.MaxHosts > maxHostMassimo {
		return cfg, fmt.Errorf("max_hosts %d fuori scala (1-%d)", cfg.MaxHosts, maxHostMassimo)
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return cfg, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	if len(cfg.Hosts) > maxHostMassimo {
		return cfg, fmt.Errorf("hosts: al massimo %d nomi", maxHostMassimo)
	}
	switch cfg.Scheme = strings.ToLower(strings.TrimSpace(cfg.Scheme)); cfg.Scheme {
	case "":
		cfg.Scheme = "http"
	case "http", "https":
	default:
		return cfg, fmt.Errorf("scheme %q non ammesso: http o https", tronca(cfg.Scheme, 20))
	}
	if strings.TrimSpace(cfg.Resolver) != "" {
		r, err := ValidaResolver(cfg.Resolver)
		if err != nil {
			return cfg, err
		}
		cfg.Resolver = r
	}
	return cfg, nil
}

var Plugin plugincontract.Plugin = subtakeover{}

func main() { serve.Serve(Plugin) }
