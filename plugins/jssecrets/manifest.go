package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
)

func (jssecrets) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "js-secrets",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryWebAppScan,
		Description: "Cerca segreti (chiavi cloud, token, chiavi private, JWT) negli script pubblici di un sito e nelle source map esposte, ed estrae endpoint e host interni. Valori sempre mascherati, nessuna verifica delle credenziali. Finding js-secret e source-map.",
		// net:public e net:private: scarica pagina, script e source map dalla URL
		// della config o dell'ingresso, solo GET e con un tetto agli script.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "url":{"type":"string","title":"URL","description":"Pagina (o script) da analizzare. Vuoto = dal nodo a monte: una URL, o la lista scripts di web-crawl"},
    "url_path":{"type":"string","title":"URL dal dato","description":"Campo da cui leggerla se in ingresso arriva un oggetto, es. url"},
    "site":{"type":"string","title":"Sito","description":"Origine a cui attribuire i finding quando arriva una lista di script, es. https://www.example.com. Vuoto = il primo script che non è di un CDN"},
    "cdn_allowlist":{"type":"array","title":"CDN ammessi","items":{"type":"string"},"maxItems":50,"description":"Host esterni da cui scaricare comunque gli script: nome esatto o *.dominio. Gli altri host terzi sono ignorati"},
    "max_scripts":{"type":"integer","title":"Script massimi","default":30,"minimum":1,"maximum":200},
    "max_script_kb":{"type":"integer","title":"KiB per script","default":2048,"minimum":1,"maximum":10240},
    "max_total_mb":{"type":"integer","title":"MiB in tutto","default":20,"minimum":1,"maximum":64},
    "source_maps":{"type":"boolean","title":"Scarica le source map","default":true,"description":"Quelle dichiarate da sourceMappingURL o dall'header SourceMap"},
    "guess_source_maps":{"type":"boolean","title":"Prova <script>.map","default":false},
    "max_map_kb":{"type":"integer","title":"KiB per source map","default":5120,"minimum":1,"maximum":20480},
    "rules":{"type":"array","title":"Solo queste regole","items":{"type":"string"},"maxItems":64,"description":"ID delle regole, es. aws-access-token, github-pat, private-key. Vuoto = tutte"},
    "disable_rules":{"type":"array","title":"Regole escluse","items":{"type":"string"},"maxItems":64,"description":"es. jwt, generic-api-key"},
    "delay_ms":{"type":"integer","title":"Pausa fra le richieste (ms)","default":100,"minimum":0,"maximum":10000},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":120000,"minimum":1,"maximum":300000},
    "insecure_tls":{"type":"boolean","title":"Accetta certificati non validi","default":false}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "url", Type: plugincontract.TypeAny, Description: "URL della pagina o di uno script, oppure la lista scripts di web-crawl"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "jssecretsresult", Description: "Script analizzati e saltati, source map, segreti per regola (mascherati), avvisi"},
			{Name: "endpoints", Type: plugincontract.TypeAny, Description: "URL e percorsi dello stesso sito trovati nel JavaScript (/api/v1/...)"},
			{Name: "hosts", Type: plugincontract.TypeAny, Description: "Host dello stesso dominio e host interni citati nel JavaScript, uno per riga"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding js-secret (uno per segreto) e source-map (una per mappa esposta)"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"script", "status", "bytes", "secrets", "source_map"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Segreti nel JavaScript di un'applicazione",
				Description: "Scarica la pagina, gli script inline e quelli dello stesso dominio e le source map dichiarate; i segreti trovati diventano js-secret con il valore mascherato. finding-filter toglie le chiavi pubbliche per design (per esempio una chiave Google Maps limitata) e notify avvisa per gli altri.",
				Config:      json.RawMessage(`{"url":"https://app.example.com/"}`),
				Chain:       []string{"js-secrets", "finding-filter", "notify"},
			},
			{
				Title:       "Tutti gli script trovati da web-crawl",
				Description: "web-crawl con iterate spento passa la lista scripts di tutte le pagine; site dice a quale sito attribuire i finding, e cdn_allowlist ammette il CDN dove l'applicazione pubblica i propri bundle. Gli altri script di terze parti sono ignorati.",
				Config:      json.RawMessage(`{"site":"https://www.example.com","cdn_allowlist":["static.example-cdn.net"],"max_scripts":100}`),
				Chain:       []string{"web-crawl", "js-secrets", "risk-score", "jira-ticket"},
			},
			{
				Title:       "Host interni citati nel JavaScript",
				Description: "I bundle citano spesso host di staging o API interne: l'uscita hosts li elenca uno per riga, split li manda uno alla volta a subdomain-takeover, che controlla i CNAME orfani. Le regole generiche e i JWT sono spenti per ridurre il rumore.",
				Config:      json.RawMessage(`{"url":"https://www.example.com/","disable_rules":["generic-api-key","jwt"],"guess_source_maps":true}`),
				Chain:       []string{"js-secrets", "split", "subdomain-takeover"},
			},
		},
	}
}
