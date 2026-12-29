// http-exposure cerca, sotto una URL di base, le risorse sensibili esposte per
// errore: repository .git e .svn, file .env, backup, dump SQL, pagine di stato
// e di debug, endpoint actuator, specifiche OpenAPI, metriche. La lista e'
// fissa e compilata nel plugin: non si possono aggiungere percorsi dalla
// config.
//
// Solo richieste di lettura: GET per le risorse piccole, HEAD per quelle che
// possono essere enormi o che non si vogliono scaricare (heap dump, archivi,
// dump SQL). Di ogni risposta si leggono al massimo 64 KiB.
//
// Uno status 200 non basta: molti siti rispondono 200 con una pagina "non
// trovato" a qualunque percorso (soft-404). Ogni controllo verifica la firma
// del contenuto, e prima di tutto si chiede un percorso casuale inesistente:
// una firma che compare anche li' non conta.
//
// Le richieste passano da netguard e non seguono i redirect. Nelle evidenze
// non finiscono mai segreti: di un .env si riportano solo i nomi delle chiavi.
package main

import (
	"context"
	"encoding/json"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type httpexposure struct{}

func (httpexposure) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "http-exposure",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryWebAppScan,
		Description: "Cerca sotto una URL i file pubblicati per errore: .git e .svn, file .env, backup e dump SQL, pagine di stato e di debug, specifiche API, metriche. Solo richieste di lettura, e conta il contenuto, non il solo status 200. Non richiede strumenti esterni; emette finding http-exposure.",
		// net:public e net:private: URL della config o dell'ingresso; intrusive:
		// prova una lista di percorsi sensibili (.git, .env, dump, actuator).
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "url":{"type":"string","title":"URL di base","description":"Senza schema si assume https. I percorsi si aggiungono al suo path. Vuoto = presa dal nodo a monte"},
    "url_path":{"type":"string","title":"URL dal dato","description":"Campo da cui leggerla se in ingresso arriva un oggetto, es. url"},
    "checks":{"type":"array","title":"Controlli","items":{"type":"string"},"description":"Sottoinsieme dei percorsi da verificare, es. /.git/HEAD, /.env. Vuoto = tutti"},
    "concurrency":{"type":"integer","title":"Richieste in parallelo","default":4,"minimum":1,"maximum":10},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":60000,"minimum":1,"maximum":120000,"description":"Dell'intera esecuzione; ogni richiesta ha comunque al massimo 15 secondi"},
    "delay_ms":{"type":"integer","title":"Pausa fra richieste (ms)","default":0,"minimum":0,"maximum":10000},
    "insecure_tls":{"type":"boolean","title":"Accetta certificati non validi","default":false},
    "emit_responses":{"type":"boolean","title":"Emetti le risposte","default":false,"description":"Espone la porta responses (risposte scaricate dai controlli) da passare a detect per il ruleset dichiarativo"}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "url", Type: plugincontract.TypeAny, Description: "URL di base (stringa o oggetto, vedi url_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "exposureresult", Description: "Baseline, esito per percorso ed eventuali errori"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding http-exposure, uno per risorsa esposta"},
			{Name: "responses", Type: "httpresponse", Description: "Risposte scaricate dai controlli (con emit_responses): stessa porta di web-crawl, da dare in pasto a detect"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"path", "status", "outcome", "severity", "detail"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Controllo completo di un sito, senza fretta",
				Description: "Tutti i controlli su un sito in produzione, con due richieste alla volta e una pausa fra l'una e l'altra per non pesare sul server. Nella tabella vedi l'esito di ogni percorso; i finding high e medium vanno trattati subito.",
				Config:      json.RawMessage(`{"url":"https://www.example.com","concurrency":2,"delay_ms":200}`),
				Chain:       []string{"http-exposure", "risk-score", "markdown-report"},
			},
			{
				Title:       "Solo le esposizioni gravi di un'applicazione in sottocartella",
				Description: "Con un path nella URL i controlli si fanno sotto quel path (security.txt e robots.txt restano alla radice). checks limita la verifica a repository, segreti e dump; jira-ticket apre un ticket per ogni risorsa esposta.",
				Config:      json.RawMessage(`{"url":"https://example.com/app","checks":["/.git/HEAD","/.git/config","/.env","/backup.sql","/dump.sql","/wp-config.php.bak"]}`),
				Chain:       []string{"http-exposure", "finding-filter", "jira-ticket"},
			},
			{
				Title:       "Applicazione Spring Boot interna con certificato autofirmato",
				Description: "Per un servizio Java raggiunto per IP: solo gli endpoint actuator e le metriche, accettando il certificato non valido. remediation-advisor indica come chiudere ciò che risulta esposto.",
				Config:      json.RawMessage(`{"url":"https://192.0.2.30:8443","checks":["/actuator","/actuator/env","/actuator/heapdump","/metrics"],"insecure_tls":true}`),
				Chain:       []string{"http-exposure", "remediation-advisor", "notify"},
			},
			{
				Title:       "Esposizioni note piu' il ruleset dichiarativo di detect",
				Description: "http-exposure sonda i percorsi sensibili e, con emit_responses, passa a detect le risposte gia' scaricate; detect vi applica il ruleset dichiarativo (versioni di server/framework, pagine di debug) senza rifare richieste. Cosi' i riconoscitori a mano e le regole-dati si sommano sulle stesse risposte.",
				Config:      json.RawMessage(`{"url":"https://www.example.com","emit_responses":true}`),
				Chain:       []string{"http-exposure", "detect", "collect", "finding-correlate"},
			},
			{
				Title:       "Esposizioni su tutti i sottodomini",
				Description: "subdomain-enum manda un sottodominio per giro: senza url il plugin lo prende dal nodo a monte e assume https. collect raccoglie i finding di tutti i giri per un report unico.",
				Config:      json.RawMessage(`{"concurrency":4,"timeout_ms":90000}`),
				Chain:       []string{"subdomain-enum", "http-exposure", "collect", "markdown-report"},
			},
		},
	}
}

func (httpexposure) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	controlli, err := scegliControlli(cfg.Checks)
	if err != nil {
		return plugincontract.Output{}, err
	}
	grezza, err := risolviURL(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	base, err := NormalizzaURL(grezza)
	if err != nil {
		return plugincontract.Output{}, err
	}
	timeout := timeoutDefault
	if cfg.TimeoutMs > 0 {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	s := &scanner{
		base:           base,
		client:         nuovoClient(cfg.TLSNonVerificato),
		paralleli:      cfg.Concurrency,
		pausa:          time.Duration(cfg.DelayMs) * time.Millisecond,
		emettiRisposte: cfg.EmettiRisposte,
	}
	res, righe, findings, completo := s.Esegui(ctx, controlli)
	render, _ := json.Marshal(map[string]any{"rows": righe})
	dati := map[string]any{"result": res}
	if cfg.EmettiRisposte {
		dati["responses"] = s.risposte
	}
	// Se anche un solo controllo non ha avuto risposta, la lista sarebbe
	// incompleta e l'host chiuderebbe i finding di quel percorso: meglio
	// non emettere l'uscita findings.
	if completo {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(findings)
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}

var Plugin plugincontract.Plugin = httpexposure{}

func main() { serve.Serve(Plugin) }
