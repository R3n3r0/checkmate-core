package main

import (
	"crypto/x509"
	"encoding/json"
	"regexp"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

type config struct {
	// URL del sito. Senza schema si assume https. Vuoto = dal dato in
	// ingresso.
	URL string `json:"url"`
	// URLPath estrae la URL da un oggetto in ingresso.
	URLPath string `json:"url_path"`
	// SpecURL e' la URL di una specifica nota, sullo stesso host: se c'e' non
	// si cercano i percorsi noti.
	SpecURL string `json:"spec_url"`
	// SpecPaths sostituisce i percorsi noti delle specifiche.
	SpecPaths []string `json:"spec_paths"`
	// GraphQL cerca gli endpoint GraphQL (default true).
	GraphQL *bool `json:"graphql"`
	// GraphQLPaths sostituisce i percorsi noti di GraphQL.
	GraphQLPaths []string `json:"graphql_paths"`
	// Introspection prova l'introspection sugli endpoint trovati (default
	// true).
	Introspection *bool `json:"introspection"`
	// DocsUI cerca Swagger UI, ReDoc e simili (default true).
	DocsUI *bool `json:"docs_ui"`
	// Probe chiama in GET/HEAD le operazioni senza parametri (default false).
	Probe bool `json:"probe"`
	// MaxProbes e' il tetto delle chiamate del probe. Default 20, massimo 100.
	MaxProbes int `json:"max_probes"`
	// MaxOperations lette da una specifica. Default 2000, massimo 10000.
	MaxOperations int `json:"max_operations"`
	// TimeoutMs dell'intera esecuzione. Default 60000, massimo 120000.
	TimeoutMs int `json:"timeout_ms"`
	// TLSNonVerificato accetta certificati non validi.
	TLSNonVerificato bool `json:"insecure_tls"`
}

const (
	kindAPI = "api-exposure"

	timeoutDefault        = 60 * time.Second
	timeoutMassimo        = 2 * time.Minute
	timeoutRichiesta      = 15 * time.Second
	maxLunghezzaURL       = 2048
	maxLunghezzaPath      = 512
	maxPercorsi           = 30
	maxSpec               = 5
	maxServer             = 20
	maxSchemi             = 50
	probeDefault          = 20
	maxProbe              = 100
	operazioniDefault     = 2000
	maxOperazioniTetto    = 10000
	maxFindingOperazioni  = 100
	maxCampiGraphQL       = 500
	maxRelazioni          = 5000
	maxCorpoSpec          = 8 << 20
	maxCorpoGraphQL       = 64 << 10
	maxCorpoIntrospezione = 4 << 20
	maxCorpoPagina        = 256 << 10
	maxCorpoProbe         = 64 << 10
	maxHeader             = 64 << 10
	maxRedirect           = 3
	maxAvvisi             = 30
	userAgent             = "Mozilla/5.0 (compatible; checkmate-api-surface/0.1)"
)

var (
	specDefault = []string{
		"/openapi.json", "/openapi.yaml", "/swagger.json", "/swagger.yaml",
		"/v3/api-docs", "/v2/api-docs", "/api-docs", "/swagger/v1/swagger.json",
		"/api/openapi.json", "/api/swagger.json", "/api/v1/openapi.json", "/.well-known/openapi.json",
	}
	graphqlDefault = []string{"/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql", "/query"}
	docsDefault    = []string{"/swagger-ui/", "/swagger-ui.html", "/swagger-ui/index.html", "/docs", "/redoc", "/api/docs"}

	// firmeDocs riconoscono le pagine di documentazione interattiva.
	firmeDocs = []struct{ nome, firma string }{
		{"swagger-ui", "swagger-ui"},
		{"redoc", "<redoc"},
		{"redoc", "redoc.standalone"},
		{"rapidoc", "<rapi-doc"},
		{"scalar", "@scalar/api-reference"},
	}

	// percorsoValido: assoluto, senza query, frammento, spazi o "..".
	percorsoValido = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$`)
	// variabileServer: le variabili {nome} delle URL dei server.
	variabileServer = regexp.MustCompile(`\{[^{}]*\}`)
	// staging: etichette di host che indicano un ambiente non di produzione.
	staging = regexp.MustCompile(`(^|[.-])(dev|develop|development|staging|stage|stg|test|testing|qa|uat|preprod|pre-prod|sandbox|demo)([0-9]*)([.-]|$)`)
)

// radiciTLS sono le radici per la verifica dei certificati: nil = quelle di
// sistema. I test vi mettono il certificato di httptest.
var radiciTLS *x509.CertPool

type apisurface struct{}

func (apisurface) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "api-surface",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryWebAppScan,
		Description: "Trova le specifiche OpenAPI/Swagger, gli endpoint GraphQL e le pagine Swagger UI di un sito. Segnala operazioni senza autenticazione, server in http o di staging, introspection e IDE GraphQL esposti. Probe GET/HEAD facoltativo. Emette operazioni, relazioni per il grafo e finding api-exposure.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "url":{"type":"string","title":"URL","description":"Sito da analizzare. Senza schema si assume https. Vuoto = presa dal nodo a monte"},
    "url_path":{"type":"string","title":"URL dal dato","description":"Campo da cui leggerla se in ingresso arriva un oggetto, es. url"},
    "spec_url":{"type":"string","title":"URL della specifica","description":"Specifica nota, sullo stesso host: se indicata non si provano i percorsi noti"},
    "spec_paths":{"type":"array","title":"Percorsi delle specifiche","items":{"type":"string"},"maxItems":30,"description":"Sostituiscono quelli noti (/openapi.json, /v3/api-docs, /swagger.json...)"},
    "graphql":{"type":"boolean","title":"Cerca GraphQL","default":true},
    "graphql_paths":{"type":"array","title":"Percorsi GraphQL","items":{"type":"string"},"maxItems":30,"description":"Sostituiscono quelli noti (/graphql, /api/graphql, /query...)"},
    "introspection":{"type":"boolean","title":"Prova l'introspection","default":true,"description":"Solo i campi dei tipi radice, non lo schema intero"},
    "docs_ui":{"type":"boolean","title":"Cerca Swagger UI e ReDoc","default":true},
    "probe":{"type":"boolean","title":"Probe delle operazioni","default":false,"description":"GET o HEAD sulle sole operazioni senza parametri, sullo stesso host, senza credenziali"},
    "max_probes":{"type":"integer","title":"Massimo chiamate del probe","default":20,"minimum":1,"maximum":100},
    "max_operations":{"type":"integer","title":"Massimo operazioni per specifica","default":2000,"minimum":1,"maximum":10000},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":60000,"minimum":1,"maximum":120000},
    "insecure_tls":{"type":"boolean","title":"Accetta certificati non validi","default":false}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "url", Type: plugincontract.TypeAny, Description: "Sito da analizzare (stringa o oggetto, vedi url_path), oppure l'uscita findings di http-exposure"},
			{Name: "endpoints", Type: plugincontract.TypeAny, Description: "Facoltativo: endpoint trovati altrove (endpoints di js-secrets o web-crawl). Quelli dello stesso host che sembrano una specifica o un GraphQL si provano oltre ai percorsi noti"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "apisurfaceresult", Description: "Specifiche, endpoint GraphQL, pagine di documentazione, probe, avvisi ed eventuale errore"},
			{Name: "operations", Type: plugincontract.TypeAny, Description: "Operazioni REST (metodo, path, sicurezza, esito del probe) e campi GraphQL dei tipi radice"},
			{Name: "spec", Type: plugincontract.TypeAny, Description: "La prima specifica trovata: url, formato, versione, titolo, server e schemi di sicurezza. Emessa solo se ce n'e' una"},
			{Name: findingkit.PortaRelazioni, Type: findingkit.TipoRelazioni, Description: "Sito → API → operazioni e server, entità → finding: per il grafo e per exposure-graph"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding api-exposure"},
		},
		UI: plugincontract.ResultUI{Type: "graph"},
		Examples: []plugincontract.Example{
			{
				Title:       "Specifiche esposte trovate da http-exposure",
				Description: "I finding di http-exposure arrivano sulla porta url: la base è il loro asset e le specifiche che ha visto (/openapi.json, /swagger.json) si leggono per prime. api-surface segnala le operazioni senza autenticazione e i server di staging, e finding-correlate li unisce sullo stesso host prima della notifica.",
				Config:      json.RawMessage(`{"docs_ui":false}`),
				Chain:       []string{"http-exposure", "api-surface", "finding-correlate", "notify"},
			},
			{
				Title:       "Endpoint scoperti nel JavaScript",
				Description: "web-crawl trova gli script, js-secrets ne estrae gli endpoint e li manda alla porta endpoints: quelli dello stesso host che sembrano una specifica o un GraphQL (/api/v2/openapi.json, /gql/graphql) si provano oltre ai percorsi noti. Il probe chiama le sole operazioni senza parametri per confermare quelle che rispondono senza credenziali.",
				Config:      json.RawMessage(`{"url":"https://www.example.com","probe":true,"max_probes":10}`),
				Chain:       []string{"web-crawl", "js-secrets", "api-surface", "risk-score"},
			},
			{
				Title:       "Backend GraphQL, con introspection",
				Description: "Per un backend GraphQL noto: delle specifiche REST si prova solo /openapi.json, di GraphQL solo i percorsi indicati. L'introspection aperta e l'IDE esposto diventano finding, e compliance-map li riporta ai controlli OWASP.",
				Config:      json.RawMessage(`{"url":"https://api.example.com","spec_paths":["/openapi.json"],"graphql_paths":["/graphql","/v2/graphql"],"docs_ui":false}`),
				Chain:       []string{"api-surface", "compliance-map", "markdown-report"},
			},
			{
				Title:       "Specifica nota di un'API interna",
				Description: "Con spec_url si legge una specifica precisa senza provare i percorsi noti: la tabella delle operazioni e il grafo mostrano cosa espone l'API, e jira-ticket apre un ticket per ogni operazione di scrittura senza autenticazione.",
				Config:      json.RawMessage(`{"url":"https://192.0.2.30:8443","spec_url":"https://192.0.2.30:8443/v3/api-docs","graphql":false,"insecure_tls":true}`),
				Chain:       []string{"api-surface", "finding-filter", "jira-ticket"},
			},
		},
		// net:public e net:private: HTTP verso l'URL della config o del nodo a
		// monte; intrusive perché prova i percorsi noti delle specifiche e di
		// GraphQL, l'introspection e fino a max_probes operazioni senza
		// autenticazione.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
	}
}
