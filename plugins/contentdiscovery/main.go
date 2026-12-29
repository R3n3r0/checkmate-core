// content-discovery cerca, sotto una URL di base, directory e file che il sito
// non collega da nessuna parte: pannelli di amministrazione, backup, file di
// configurazione, repository, log, API non documentate. E' la ricerca a
// dizionario alla dirbuster: si prova ogni voce di un dizionario e si guarda
// la risposta.
//
// Il dizionario e' compilato nel plugin (parole.txt), con una categoria per
// voce che decide la gravita'; la config puo' aggiungere voci e estensioni.
//
// Molti siti rispondono 200 a qualunque percorso (soft-404) o rimandano tutto
// alla home. Prima di ogni directory si chiedono percorsi casuali inesistenti,
// uno per estensione, e una risposta uguale a quella non conta.
//
// Solo GET, senza seguire i redirect, attraverso netguard, a un ritmo
// limitato (rate_limit). Se il sito o il suo WAF iniziano a bloccare
// di fila (429, challenge di Cloudflare) la scansione si ferma e i finding
// non si emettono: un elenco parziale farebbe chiudere all'host i finding dei
// percorsi non provati. Un percorso bloccato da solo, da una regola del WAF,
// si annota e si va avanti.
package main

import (
	"context"
	"encoding/json"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type contentdiscovery struct{}

func (contentdiscovery) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "content-discovery",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryWebAppScan,
		Description: "Ricerca a dizionario, alla dirbuster, di directory e file non collegati dal sito: pannelli, backup, configurazioni, repository, log, API. Riconosce le pagine soft-404, va a ritmo limitato e si ferma se il sito blocca. Senza strumenti esterni; emette finding content-discovery.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "url":{"type":"string","title":"URL di base","description":"Senza schema si assume https. Le voci si cercano sotto il suo path. Vuoto = presa dal nodo a monte"},
    "url_path":{"type":"string","title":"URL dal dato","description":"Campo da cui leggerla se in ingresso arriva un oggetto, es. url"},
    "wordlist":{"type":"string","title":"Dizionario","enum":["builtin","none"],"default":"builtin","description":"builtin = il dizionario del plugin (circa 330 voci); none = solo le voci di words"},
    "categories":{"type":"array","title":"Categorie","items":{"type":"string","enum":["vcs","backup","config","debug","admin","auth","api","upload","docs","generic","public"]},"description":"Solo queste categorie del dizionario. Vuoto = tutte"},
    "words":{"type":"array","title":"Voci in più","items":{"type":"string"},"description":"Percorsi relativi alla directory, es. old-admin/ o export.csv; una barra finale indica una directory. Massimo 5000"},
    "extensions":{"type":"array","title":"Estensioni","items":{"type":"string"},"description":"Provate sulle voci senza estensione, es. php, bak, zip. Massimo 10"},
    "recursion_depth":{"type":"integer","title":"Livelli di ricorsione","default":0,"minimum":0,"maximum":3,"description":"Quanti livelli di directory trovate esplorare (al massimo 25 directory). 0 = solo la base"},
    "rate_limit":{"type":"integer","title":"Richieste al secondo","default":10,"minimum":1,"maximum":100},
    "concurrency":{"type":"integer","title":"Richieste in parallelo","default":4,"minimum":1,"maximum":16},
    "max_requests":{"type":"integer","title":"Richieste massime","default":3000,"minimum":1,"maximum":20000,"description":"Baseline comprese. Raggiunto il tetto la scansione si ferma e i finding non si emettono"},
    "exclude":{"type":"array","title":"Path esclusi","items":{"type":"string"},"description":"Prefissi da non provare, es. /logout"},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":300000,"minimum":1,"maximum":540000,"description":"Dell'intera esecuzione; ogni richiesta ha comunque al massimo 15 secondi"},
    "insecure_tls":{"type":"boolean","title":"Accetta certificati non validi","default":false}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "url", Type: plugincontract.TypeAny, Description: "URL di base (stringa o oggetto, vedi url_path)"},
			{Name: "known", Type: plugincontract.TypeAny, Description: "URL già note, es. pages o endpoints di web-crawl: ciò che il sito collega non diventa un finding"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "discoveryresult", Description: "Richieste, directory, baseline, blocchi ed errori"},
			{Name: "found", Type: plugincontract.TypeAny, Description: "Un oggetto per percorso trovato: url, path, status, length, category, outcome, known"},
			{Name: "urls", Type: plugincontract.TypeAny, Description: "Le URL trovate e non note, per http-headers, http-exposure o nuclei-scan"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding content-discovery, uno per percorso trovato e non noto"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"path", "status", "length", "category", "outcome", "known"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Percorsi nascosti di un sito, senza disturbarlo",
				Description: "Il dizionario del plugin a 5 richieste al secondo. web-crawl, con iterate spento, passa le pagine che il sito collega sulla porta known: restano finding solo i percorsi che nessuna pagina collega. risk-score li ordina e markdown-report ne fa un rapporto.",
				Config:      json.RawMessage(`{"url":"https://www.example.com","rate_limit":5,"concurrency":2}`),
				Chain:       []string{"web-crawl", "content-discovery", "risk-score", "markdown-report"},
			},
			{
				Title:       "Applicazione PHP, con estensioni e un livello di ricorsione",
				Description: "Le voci senza estensione si provano anche come .php, .bak e .old, e nelle directory trovate (admin/, backup/...) si ripete la ricerca. Le URL trovate vanno a http-exposure, che ne verifica il contenuto.",
				Config:      json.RawMessage(`{"url":"https://app.example.com","extensions":["php","bak","old"],"recursion_depth":1,"max_requests":8000,"timeout_ms":480000}`),
				Chain:       []string{"content-discovery", "http-exposure", "notify"},
			},
			{
				Title:       "Solo backup, configurazioni e repository",
				Description: "Le categorie più gravi del dizionario, più due voci proprie dell'applicazione. Pochi minuti anche su un sito lento; jira-ticket apre un ticket per ogni file trovato.",
				Config:      json.RawMessage(`{"url":"https://shop.example.com","categories":["vcs","backup","config"],"words":["export/ordini.csv","db-old/"]}`),
				Chain:       []string{"content-discovery", "finding-filter", "jira-ticket"},
			},
		},
		// net:public e net:private: HTTP verso il sito della config o del nodo a
		// monte; intrusive perché è una ricerca a dizionario di percorsi.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
	}
}

func (contentdiscovery) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	voci, err := scegliVoci(cfg)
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
	noti, err := leggiNoti(in.Data["known"], base)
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
		base:       base,
		client:     nuovoClient(cfg.TLSNonVerificato),
		voci:       voci,
		estensioni: cfg.Extensions,
		esclusi:    cfg.Exclude,
		ricorsione: cfg.RecursionDepth,
		paralleli:  cfg.Concurrency,
		rate:       cfg.RateLimit,
		massimo:    cfg.MaxRequests,
		noti:       noti,
	}
	esito := s.Esegui(ctx)
	render, _ := json.Marshal(map[string]any{"rows": esito.Righe})
	dati := map[string]any{"result": esito.Risultato, "found": esito.Trovati, "urls": esito.URL}
	if esito.Completo {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(esito.Finding)
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}

var Plugin plugincontract.Plugin = contentdiscovery{}

func main() { serve.Serve(Plugin) }
