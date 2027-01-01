package main

import (
	"crypto/x509"
	"encoding/json"
	"time"

	"go-va-continous-scanner/plugincontract"
)

type config struct {
	// URL da controllare. Senza schema si assume https. Vuoto = dal dato in
	// ingresso.
	URL string `json:"url"`
	// URLPath estrae la URL da un oggetto in ingresso.
	URLPath string `json:"url_path"`
	// Checks limita i controlli a questi gruppi. Vuoto = tutti.
	Checks []string `json:"checks"`
	// FollowRedirects segue fino a 3 redirect, solo sulla stessa origine.
	FollowRedirects bool `json:"follow_redirects"`
	// TimeoutMs limita l'intera esecuzione. Default 60000, massimo 120000.
	TimeoutMs int `json:"timeout_ms"`
	// DelayMs e' la pausa fra una richiesta e l'altra. Massimo 10000.
	DelayMs int `json:"delay_ms"`
	// TLSNonVerificato accetta certificati non validi.
	TLSNonVerificato bool `json:"insecure_tls"`
	// EmettiRisposte accende la porta responses con le pagine GET scaricate,
	// nella stessa forma di web-crawl, da passare a detect.
	EmettiRisposte bool `json:"emit_responses"`
}

const (
	kindMisconfig = "web-misconfig"

	timeoutDefault = 60 * time.Second
	timeoutMassimo = 2 * time.Minute
	// timeoutRichiesta e' il tetto di ogni singola richiesta.
	timeoutRichiesta = 15 * time.Second
	pausaMassimaMs   = 10000
	maxLunghezzaURL  = 4096
	// maxRedirect vale solo con follow_redirects.
	maxRedirect = 3

	// maxCorpo e' quanto di ogni risposta si legge.
	maxCorpo  = 64 << 10
	maxHeader = 64 << 10

	// origineSonda e' l'Origin inviata per il controllo CORS: un nome sotto
	// .invalid (RFC 2606), che non potra' mai appartenere a nessuno.
	origineSonda = "https://checkmate.invalid"
	userAgent    = "checkmate-web-misconfig/0.1"
)

// Gruppi di controlli selezionabili con checks.
const (
	gruppoCORS     = "cors"
	gruppoMetodi   = "methods"
	gruppoTrace    = "trace"
	gruppoListing    = "directory-listing"
	gruppoSecurity   = "security-txt"
	gruppoErrori     = "error-page"
	gruppoHostHeader = "host-header"
)

var gruppi = []string{gruppoCORS, gruppoMetodi, gruppoTrace, gruppoListing, gruppoSecurity, gruppoErrori, gruppoHostHeader}

// radiciTLS sono le radici per la verifica dei certificati: nil = quelle di
// sistema. I test vi mettono il certificato di httptest.
var radiciTLS *x509.CertPool

type webmisconfig struct{}

func (webmisconfig) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "web-misconfig",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryWebAppScan,
		Description: "Errori di configurazione di un sito: CORS permissivo, metodi pericolosi e TRACE, directory listing, security.txt assente o scaduto, pagine d'errore con stack trace, host header injection (host riflesso in una URL, radice del reset poisoning). Mai PUT o DELETE; emette finding web-misconfig.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "url":{"type":"string","title":"URL","description":"Senza schema si assume https. Le directory comuni si cercano sotto il suo path. Vuoto = presa dal nodo a monte"},
    "url_path":{"type":"string","title":"URL dal dato","description":"Campo da cui leggerla se in ingresso arriva un oggetto, es. url"},
    "checks":{"type":"array","title":"Controlli","items":{"type":"string","enum":["cors","methods","trace","directory-listing","security-txt","error-page","host-header"]},"description":"Sottoinsieme dei gruppi di controlli. Vuoto = tutti"},
    "follow_redirects":{"type":"boolean","title":"Segui i redirect","default":false,"description":"Al massimo 3, solo sulla stessa origine"},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":60000,"minimum":1,"maximum":120000,"description":"Dell'intera esecuzione; ogni richiesta ha comunque al massimo 15 secondi"},
    "delay_ms":{"type":"integer","title":"Pausa fra richieste (ms)","default":0,"minimum":0,"maximum":10000},
    "insecure_tls":{"type":"boolean","title":"Accetta certificati non validi","default":false},
    "emit_responses":{"type":"boolean","title":"Emetti le risposte","default":false,"description":"Espone la porta responses (pagine GET scaricate) da passare a detect per il ruleset dichiarativo"}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "url", Type: plugincontract.TypeAny, Description: "URL da controllare (stringa o oggetto, vedi url_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "misconfigresult", Description: "Esito per controllo ed eventuali errori"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding web-misconfig, uno per problema"},
			{Name: "responses", Type: "httpresponse", Description: "Pagine GET scaricate dai controlli (con emit_responses): stessa porta di web-crawl, da dare a detect"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"check", "status", "outcome", "severity", "detail"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Configurazione di un sito pubblico",
				Description: "Tutti i controlli sulla home di un sito in produzione, con una pausa fra le richieste: una quindicina in tutto. Un CORS che riflette l'Origin con le credenziali è high e va corretto subito; risk-score mette i finding in ordine.",
				Config:      json.RawMessage(`{"url":"https://www.example.com","delay_ms":200}`),
				Chain:       []string{"web-misconfig", "risk-score", "markdown-report"},
			},
			{
				Title:       "CORS e metodi di un'API",
				Description: "Solo CORS, metodi dichiarati e TRACE su un'API: i controlli che contano per un backend chiamato dal browser. remediation-advisor indica come restringere le origini ammesse.",
				Config:      json.RawMessage(`{"url":"https://api.example.com/v1","checks":["cors","methods","trace"]}`),
				Chain:       []string{"web-misconfig", "remediation-advisor", "notify"},
			},
			{
				Title:       "Pannello interno con certificato autofirmato",
				Description: "Directory listing e pagine di errore di un'applicazione interna raggiunta per IP, accettando il certificato non valido e seguendo il redirect verso la pagina iniziale. jira-ticket apre un ticket per ogni problema.",
				Config:      json.RawMessage(`{"url":"https://192.0.2.40:8443/app","checks":["directory-listing","error-page"],"follow_redirects":true,"insecure_tls":true}`),
				Chain:       []string{"web-misconfig", "finding-filter", "jira-ticket"},
			},
			{
				Title:       "Configurazione di tutti i sottodomini",
				Description: "subdomain-enum manda un sottodominio per giro: senza url il plugin lo prende dal nodo a monte e assume https. collect raccoglie i finding di tutti i giri per un report unico.",
				Config:      json.RawMessage(`{"timeout_ms":90000}`),
				Chain:       []string{"subdomain-enum", "web-misconfig", "collect", "markdown-report"},
			},
		},
		// net:public e net:private: richieste verso l'URL della config o del nodo
		// a monte; intrusive perché manda OPTIONS, TRACE, Origin falsi e richieste
		// a percorsi inesistenti per le pagine di errore, che lasciano tracce nei
		// log e nel WAF.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
	}
}
