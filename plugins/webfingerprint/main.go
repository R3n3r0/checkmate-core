// web-fingerprint riconosce le tecnologie di un sito web (server, linguaggi,
// framework, CMS, librerie JavaScript, CDN e WAF) da header, cookie, meta,
// HTML, nomi e intestazioni degli script e hash mmh3 della favicon, con la
// versione quando il sito la rivela.
//
// Per ogni tecnologia con un CPE noto emette una riga services nella forma
// di banner-grab (host, port, protocol, product, version, cpe): cve-lookup la
// accetta, e la catena kev-check, epss-score, risk-score si applica anche al
// livello applicativo web. Per le tecnologie con una versione verifica la fine
// del supporto con la libreria eol (endoflife.date v1, cache e tabella
// embedded) ed emette eol-software: mai senza versione.
//
// Poche GET via netguard: la pagina, la favicon e al massimo max_scripts
// script dello stesso host, di cui si legge solo l'inizio. Le versioni dedotte
// sono imprecise: ogni tecnologia ha una confidenza in evidence.
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

const (
	kindTecnologia = "web-technology"
	kindEOL        = "eol-software"

	timeoutDefault   = 30 * time.Second
	timeoutMassimo   = 2 * time.Minute
	timeoutRichiesta = 15 * time.Second
	maxLunghezzaURL  = 4096
	maxRedirect      = 5
	scriptDefault    = 3
	maxScript        = 10
	maxScriptPagina  = 200
	maxCorpo         = 1 << 20
	maxBundle        = 16 << 10
	maxFavicon       = 256 << 10
	maxHeader        = 64 << 10
	maxCookie        = 50
	maxAvvisi        = 20
	ttlDefaultOre    = 24
	maxTTLOre        = 168
	// unAnno: oltre questi giorni dalla fine del supporto eol-software e' high.
	unAnno    = 365
	userAgent = "Mozilla/5.0 (compatible; checkmate-web-fingerprint/0.1)"
)

// radiciTLS sono le radici per la verifica dei certificati: nil = quelle di
// sistema. I test vi mettono il certificato di httptest.
var radiciTLS *x509.CertPool

// adesso e' l'orologio per la valutazione EOL; i test lo fissano.
var adesso = time.Now

type webfingerprint struct{}

func (webfingerprint) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "web-fingerprint",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryWebAppScan,
		Description: "Riconosce server, linguaggi, framework, CMS, librerie JavaScript, CDN e WAF di un sito da header, cookie, HTML, script e mmh3 della favicon. Ricava il CPE per cve-lookup (uscita services come banner-grab) e la fine del supporto da endoflife.date. Finding web-technology ed eol-software.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "url":{"type":"string","title":"URL","description":"Pagina da analizzare. Senza schema si assume https. Vuoto = presa dal nodo a monte"},
    "url_path":{"type":"string","title":"URL dal dato","description":"Campo da cui leggerla se in ingresso arriva un oggetto, es. url"},
    "follow_redirects":{"type":"boolean","title":"Segui i redirect","default":true,"description":"Al massimo 5, solo sullo stesso host"},
    "favicon":{"type":"boolean","title":"Hash della favicon","default":true,"description":"Scarica la favicon (al massimo 256 KiB) e ne calcola l'mmh3, lo stesso di Shodan"},
    "max_scripts":{"type":"integer","title":"Script da leggere","default":3,"minimum":0,"maximum":10,"description":"Script dello stesso host di cui si leggono i primi 16 KiB, per la versione nell'intestazione (jQuery v3.5.1)"},
    "eol":{"type":"boolean","title":"Verifica la fine del supporto","default":true},
    "eol_offline":{"type":"boolean","title":"EOL senza rete","default":false,"description":"Usa solo la tabella embedded di endoflife.date"},
    "eol_ttl_hours":{"type":"integer","title":"Cache EOL (ore)","default":24,"minimum":1,"maximum":168},
    "min_confidence":{"type":"integer","title":"Confidenza minima","default":0,"minimum":0,"maximum":100,"description":"Le tecnologie con una confidenza più bassa non diventano finding né servizi"},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":30000,"minimum":1,"maximum":120000},
    "insecure_tls":{"type":"boolean","title":"Accetta certificati non validi","default":false},
    "emit_responses":{"type":"boolean","title":"Emetti la risposta","default":false,"description":"Espone la porta responses con la pagina analizzata, da passare a detect per il ruleset dichiarativo"}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "url", Type: plugincontract.TypeAny, Description: "URL da analizzare (stringa o oggetto, vedi url_path), per esempio una pagina di web-crawl"},
		},
		Outputs: []plugincontract.Port{
			{Name: "services", Type: plugincontract.TypeAny, Description: "Una riga per tecnologia con CPE: host, port, protocol, service, product, version, cpe. Accettata da cve-lookup"},
			{Name: "technologies", Type: plugincontract.TypeAny, Description: "Tecnologie riconosciute con versione, categorie, confidenza, fonti, CPE ed EOL"},
			{Name: "favicons", Type: plugincontract.TypeAny, Description: "Favicon lette: URL, dimensione e mmh3 (per cercarlo su Shodan con http.favicon.hash)"},
			{Name: "result", Type: "fingerprintresult", Description: "URL finale, status, conteggi, avvisi ed eventuale errore"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding web-technology (uno per tecnologia) ed eol-software (versioni fuori supporto)"},
			{Name: "responses", Type: "httpresponse", Description: "La pagina analizzata (con emit_responses): stessa porta di web-crawl, da dare a detect"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"name", "version", "categories", "confidence", "cpe", "eol"}},
		Examples: []plugincontract.Example{
			{
				Title:       "CVE delle tecnologie web di un sito",
				Description: "web-fingerprint riconosce server, CMS e librerie con la loro versione e passa i CPE sull'uscita services a cve-lookup; kev-check ed epss-score segnalano le CVE sfruttate e probabili, risk-score le ordina per asset.",
				Config:      json.RawMessage(`{"url":"https://www.example.com/"}`),
				Chain:       []string{"web-fingerprint", "cve-lookup", "kev-check", "epss-score", "risk-score"},
			},
			{
				Title:       "Software fuori supporto su tutto il sito",
				Description: "web-crawl manda una pagina per giro; web-fingerprint riconosce le tecnologie di ognuna e, con la fine del supporto presa dalla tabella embedded senza rete, emette eol-software per le versioni scadute (high se da più di un anno). jira-ticket apre un ticket per ciascuna.",
				Config:      json.RawMessage(`{"eol_offline":true,"max_scripts":5}`),
				Chain:       []string{"web-crawl", "web-fingerprint", "finding-filter", "jira-ticket"},
			},
			{
				Title:       "Solo le tecnologie certe, per l'inventario",
				Description: "Con min_confidence 80 restano solo le tecnologie dichiarate da un header, da un meta generator o dall'intestazione di un bundle: le deduzioni da nomi di file e favicon non diventano finding. compliance-map riporta web-technology ed eol-software ai controlli di inventario e software supportato.",
				Config:      json.RawMessage(`{"url":"https://portale.example.com/","min_confidence":80,"favicon":false}`),
				Chain:       []string{"web-fingerprint", "compliance-map", "markdown-report"},
			},
			{
				Title:       "Pannello interno con certificato aziendale",
				Description: "Su un pannello di amministrazione con un certificato non verificabile, insecure_tls permette comunque di leggerne header e HTML; un Jenkins o un Grafana fuori supporto diventa un eol-software, che remediation-advisor trasforma in un'azione di aggiornamento.",
				Config:      json.RawMessage(`{"url":"https://192.0.2.40:8443/","insecure_tls":true,"timeout_ms":10000}`),
				Chain:       []string{"web-fingerprint", "remediation-advisor", "notify"},
			},
		},
		// net:public e net:private: GET della pagina, di qualche script e della
		// favicon dall'URL della config o del nodo a monte, ed endoflife.date. Poche
		// richieste normali, quindi niente intrusive.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate},
	}
}

func (webfingerprint) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	o, err := valida(cfg)
	if err != nil {
		return plugincontract.Output{}, err
	}
	grezza, err := risolviURL(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	u, err := NormalizzaURL(grezza)
	if err != nil {
		return plugincontract.Output{}, err
	}
	t, err := Tabella()
	if err != nil {
		return plugincontract.Output{}, err
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %s", pulisci(err))
	}
	cctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()

	a := &analisi{o: o, tab: t, base: u}
	a.client = nuovoClient(o)
	a.esegui(cctx)
	if ctx.Err() != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %s", pulisci(ctx.Err()))
	}
	return a.output(), nil
}

var Plugin plugincontract.Plugin = webfingerprint{}

func main() { serve.Serve(Plugin) }
