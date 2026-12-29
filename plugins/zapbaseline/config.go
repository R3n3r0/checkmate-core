package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
)

type config struct {
	// Target e' la URL http/https da cui parte lo spider. Vuoto = preso dal
	// nodo a monte.
	Target     string `json:"target"`
	TargetPath string `json:"target_path"`
	// SpecURL e' la URL di una specifica OpenAPI o Swagger da importare.
	// Vuoto = presa dalla porta spec, se collegata.
	SpecURL string `json:"spec_url"`
	// SpiderMinuti e' la durata massima dello spider. Default 2, massimo 5.
	SpiderMinuti int `json:"spider_minutes"`
	// Profondita e' la profondita' massima dello spider. Default 5.
	Profondita int `json:"spider_depth"`
	// MaxFigli limita i figli visitati per nodo (0 = nessun limite).
	MaxFigli int `json:"spider_max_children"`
	// AttesaPassiva e' l'attesa massima della scansione passiva. Default 3.
	AttesaPassiva int `json:"passive_wait_minutes"`
	// Esclusi sono prefissi di path da non visitare (/logout, /admin).
	Esclusi []string `json:"exclude_paths"`
	// RegoleSpente sono gli id delle regole passive da disattivare.
	RegoleSpente []int `json:"disable_rules"`
	// MinRischio: info, low (default), medium, high.
	MinRischio string `json:"min_risk"`
	// MinConfidenza: low (default), medium, high, confirmed.
	MinConfidenza string `json:"min_confidence"`
	// Raggruppa: "path" (default, un finding per regola e modello di path) o
	// "alert" (uno per regola, con i path in evidence).
	Raggruppa string `json:"group_by"`
	// ConEvidenza mette in evidence il testo che ha fatto scattare la regola.
	// Default no: per le regole sulle informazioni esposte e' il segreto.
	ConEvidenza bool `json:"include_evidence"`
	// HeapMB e' la memoria di Java. Default 1024, da 512 a 1536.
	HeapMB int `json:"heap_mb"`
	// TimeoutMs limita l'intera esecuzione. Default 480000, massimo 540000.
	TimeoutMs int `json:"timeout_ms"`
}

type zapbaseline struct{}

func (zapbaseline) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "zap-baseline",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryWebAppScan,
		Description: "DAST passivo con OWASP ZAP: spider, scansione passiva e import OpenAPI (solo GET), senza active scan. Tutto il traffico di ZAP passa dal proxy netguard. Richiede ZAP e una JRE nel rootfs (immagine con ZAP=1). Finding dast-alert per regola e modello di path.",
		Requires:    []string{"java"},
		// ZAP fa rete da solo: il proxy netguard e' obbligatorio.
		NetguardProxy: true,
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "target":{"type":"string","title":"URL di partenza","description":"URL http/https da cui parte lo spider. Vuoto = presa dal nodo a monte"},
    "target_path":{"type":"string","title":"URL dal dato","description":"Campo da cui leggerla se in ingresso arriva un oggetto, es. url"},
    "spec_url":{"type":"string","title":"Specifica OpenAPI","description":"URL della specifica OpenAPI o Swagger da importare (solo le operazioni GET e HEAD). Vuoto = dalla porta spec"},
    "spider_minutes":{"type":"integer","title":"Durata dello spider (minuti, 1-5)","default":2},
    "spider_depth":{"type":"integer","title":"Profondità dello spider (1-10)","default":5},
    "spider_max_children":{"type":"integer","title":"Figli per nodo (0 = senza limite, massimo 1000)","default":0},
    "passive_wait_minutes":{"type":"integer","title":"Attesa della scansione passiva (minuti, 1-5)","default":3},
    "exclude_paths":{"type":"array","title":"Path esclusi","items":{"type":"string"},"description":"Prefissi di path da non visitare, es. /logout"},
    "disable_rules":{"type":"array","title":"Regole passive spente","items":{"type":"integer"},"description":"Id delle regole di ZAP da disattivare, es. 10096"},
    "min_risk":{"type":"string","title":"Rischio minimo","enum":["info","low","medium","high"],"default":"low"},
    "min_confidence":{"type":"string","title":"Confidenza minima","enum":["low","medium","high","confirmed"],"default":"low"},
    "group_by":{"type":"string","title":"Un finding per","enum":["path","alert"],"default":"path","description":"path = regola e modello di path; alert = regola, con i path in evidence"},
    "include_evidence":{"type":"boolean","title":"Testo rilevato in evidence","default":false,"description":"Per le regole sulle informazioni esposte è il dato esposto"},
    "heap_mb":{"type":"integer","title":"Memoria di Java (MiB, 512-1536)","default":1024},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":480000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "target", Type: plugincontract.TypeAny, Description: "URL da cui parte lo spider (stringa o oggetto, vedi target_path)"},
			{Name: "spec", Type: plugincontract.TypeAny, Description: "Specifica OpenAPI da importare: l'uscita spec di api-surface (campo url) o una URL"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: plugincontract.TypeAny, Description: "Bersaglio, raggiungibilità, versione di ZAP, operazioni importate, conteggi per rischio, durata, avvisi"},
			{Name: "alerts", Type: plugincontract.TypeAny, Description: "Una riga per regola e modello di path: rischio, confidenza, regola, path, istanze"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding dast-alert. Assente se il bersaglio non risponde o ZAP non completa il piano"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"risk", "confidence", "alert", "plugin_id", "path", "instances"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Baseline di un sito, con un ticket per gli avvisi medi",
				Description: "Spider di due minuti e scansione passiva sul sito pubblico. finding-filter toglie le eccezioni accettate, jira-ticket apre un ticket per ogni regola e path, ticket-sync li chiude quando l'avviso sparisce.",
				Config:      json.RawMessage(`{"target":"https://www.example.com","min_risk":"medium","exclude_paths":["/logout"]}`),
				Chain:       []string{"zap-baseline", "finding-filter", "jira-ticket", "ticket-sync"},
			},
			{
				Title:       "API trovate da api-surface",
				Description: "api-surface trova la specifica OpenAPI; la sua uscita spec arriva alla porta spec e zap-baseline ne importa le sole operazioni GET e HEAD, così la scansione passiva vede anche gli endpoint che lo spider non raggiunge. compliance-map porta gli avvisi sui controlli OWASP.",
				Config:      json.RawMessage(`{"target":"https://api.example.com","spider_minutes":1,"passive_wait_minutes":2,"group_by":"alert"}`),
				Chain:       []string{"api-surface", "zap-baseline", "compliance-map", "markdown-report"},
			},
			{
				Title:       "Tutti i sottodomini, un sito per giro",
				Description: "Senza target il bersaglio arriva da subdomain-enum, un sottodominio per giro: un nome senza schema diventa https://nome/. Solo gli avvisi con confidenza almeno media, la regola 10096 (timestamp) spenta. collect raccoglie i finding di tutti i siti e notify li consegna.",
				Config:      json.RawMessage(`{"min_confidence":"medium","disable_rules":[10096],"timeout_ms":420000}`),
				Chain:       []string{"subdomain-enum", "zap-baseline", "collect", "notify"},
			},
		},
		// net:public e net:private: ZAP va verso il target della config o del
		// nodo a monte e scarica spec_url; intrusive perché lo spider di ZAP
		// percorre il sito per minuti con molte richieste, anche senza active
		// scan.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
	}
}
