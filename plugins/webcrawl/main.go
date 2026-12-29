// web-crawl visita un sito partendo da una URL e ne ricava le pagine, gli
// script, i form e gli endpoint, per far girare i plugin web che guardano
// una sola URL (http-headers, web-misconfig, http-exposure, js-secrets) su
// ogni pagina, con le Items.
//
// E' un crawler senza JavaScript, confinato allo stesso host (schema, host e
// porta della URL di partenza). Legge robots.txt, anche come fonte di
// percorsi, la sitemap e le sitemap index (anche gzip), i link, i form e gli
// script delle pagine HTML. Facoltativamente chiede a Wayback Machine (CDX)
// le URL archiviate dell'host: e' spento di default perche' dal 2026 il
// servizio risponde 429 con facilita', e comunque limitato a 20 richieste al
// minuto per processo.
//
// E' un nodo di discovery puro: non emette finding. I segreti negli script li
// cerca js-secrets, che legge l'uscita scripts.
//
// Solo GET, una richiesta alla volta con una pausa configurabile. Nessun form
// viene inviato; le URL che sembrano azioni (logout, delete, unsubscribe...)
// non vengono visitate. I percorsi con identificativi (numeri, UUID, hash)
// vengono ridotti a un modello, e per ogni modello si visitano al massimo
// per_template URL: un catalogo di 100000 prodotti non diventa 100000 giri.
//
// Le richieste passano da netguard. Le URL in uscita sono senza credenziali,
// frammento e, salvo keep_query, query: i nomi dei parametri restano negli
// endpoint, i valori no.
package main

import (
	"context"
	"encoding/json"
	"fmt"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type webcrawl struct{}

func (webcrawl) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "web-crawl",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryWebAppScan,
		Description: "Visita un sito restando sullo stesso host (link, robots.txt, sitemap, Wayback facoltativo) e ne ricava pagine, script, form ed endpoint, per far girare i plugin web su ogni pagina. Solo GET, nessun form inviato, niente logout o delete, URL con identificativi raggruppate. Non emette finding.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "url":{"type":"string","title":"URL di partenza","description":"Senza schema si assume https. Vuoto = presa dal nodo a monte"},
    "url_path":{"type":"string","title":"URL dal dato","description":"Campo da cui leggerla se in ingresso arriva un oggetto, es. url"},
    "max_pages":{"type":"integer","title":"Pagine massime","default":100,"minimum":1,"maximum":1000},
    "max_depth":{"type":"integer","title":"Profondità massima","default":3,"minimum":0,"maximum":10,"description":"Salti di link dalla URL di partenza. 0 = solo la pagina di partenza (le URL di sitemap e robots.txt contano come primo salto)"},
    "per_template":{"type":"integer","title":"URL per modello di percorso","default":50,"minimum":1,"maximum":200,"description":"Le URL con numeri, UUID o hash nel percorso sono raggruppate per modello (/prodotti/{id}): oltre questo numero non vengono visitate"},
    "respect_robots":{"type":"boolean","title":"Rispetta robots.txt","default":true,"description":"I percorsi vietati non vengono visitati, ma compaiono comunque negli endpoint"},
    "sitemap":{"type":"boolean","title":"Leggi la sitemap","default":true},
    "wayback":{"type":"boolean","title":"URL archiviate da Wayback Machine","default":false,"description":"Una sola richiesta CDX per esecuzione; le URL finiscono negli endpoint, non vengono visitate"},
    "wayback_limit":{"type":"integer","title":"URL massime da Wayback","default":500,"minimum":1,"maximum":5000},
    "exclude":{"type":"array","title":"Percorsi da escludere","items":{"type":"string","maxLength":500},"maxItems":50,"description":"Espressioni regolari RE2 sul percorso, es. ^/admin"},
    "keep_query":{"type":"boolean","title":"Conserva la query","default":false,"description":"Di default la query si toglie: i nomi dei parametri restano negli endpoint, i valori (che possono essere token) no"},
    "iterate":{"type":"boolean","title":"Un giro per pagina","default":true,"description":"Se attivo i nodi a valle ricevono una pagina alla volta sulla porta page; se spento ricevono le liste intere (serve per collegare scripts a js-secrets)"},
    "delay_ms":{"type":"integer","title":"Pausa fra le richieste (ms)","default":200,"minimum":0,"maximum":10000},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":120000,"minimum":1,"maximum":540000,"description":"Durata massima della visita: allo scadere si tiene quanto trovato"},
    "insecure_tls":{"type":"boolean","title":"Accetta certificati non validi","default":false},
    "emit_responses":{"type":"boolean","title":"Emetti le risposte","default":false,"description":"Accende la porta responses con status, header e corpo (troncato) delle pagine visitate, per i plugin che le analizzano senza rifare la richiesta"},
    "max_responses":{"type":"integer","title":"Risposte massime","default":50,"minimum":1,"maximum":1000,"description":"Quante risposte emettere sulla porta responses"}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "url", Type: plugincontract.TypeAny, Description: "URL di partenza (stringa o oggetto, vedi url_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: portaPagina, Type: "url", Description: "Una pagina per giro (con iterate attivo)"},
			{Name: "pages", Type: plugincontract.TypeAny, Description: "Pagine visitate: url, status, profondità, titolo, modello, fonte"},
			{Name: "scripts", Type: plugincontract.TypeAny, Description: "URL degli script delle pagine, anche di altri host. Accettata da js-secrets"},
			{Name: "forms", Type: plugincontract.TypeAny, Description: "Form trovati: pagina, action, metodo, nomi e tipi dei campi (mai i valori), login"},
			{Name: "endpoints", Type: plugincontract.TypeAny, Description: "URL dello stesso host trovate ma non necessariamente visitate (robots, sitemap, form, Wayback), con i nomi dei parametri"},
			{Name: "count", Type: "number", Description: "Numero di pagine visitate"},
			{Name: "result", Type: "crawlresult", Description: "Riepilogo: richieste, URL saltate e perché, avvisi"},
			{Name: portaRisposte, Type: "httpresponse", Description: "Con emit_responses: status, header e corpo (troncato) delle pagine visitate, per i plugin di detection"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"url", "status", "depth", "title", "template", "source"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Header di sicurezza su ogni pagina di un sito",
				Description: "web-crawl visita fino a 100 pagine del sito e manda a valle una pagina per giro: http-headers e web-misconfig girano su ciascuna, collect raccoglie i finding e finding-correlate li raggruppa per host.",
				Config:      json.RawMessage(`{"url":"https://www.example.com/","max_pages":100}`),
				Chain:       []string{"web-crawl", "http-headers", "collect", "finding-correlate"},
			},
			{
				Title:       "Segreti negli script di tutto il sito",
				Description: "Con iterate spento le liste arrivano intere: l'uscita scripts, con gli script di tutte le pagine visitate, va a js-secrets, che scarica quelli dello stesso sito e cerca segreti e source map; finding-filter toglie le eccezioni note e notify avvisa.",
				Config:      json.RawMessage(`{"url":"https://app.example.com/","max_pages":200,"iterate":false}`),
				Chain:       []string{"web-crawl", "js-secrets", "finding-filter", "notify"},
			},
			{
				Title:       "Catalogo grande con archivio Wayback",
				Description: "Un e-commerce con migliaia di schede prodotto: per_template 20 visita al massimo 20 URL per modello (/prodotti/{id}), exclude salta il carrello, e Wayback aggiunge agli endpoint le URL archiviate, che http-exposure può controllare.",
				Config:      json.RawMessage(`{"url":"https://shop.example.com/","max_pages":300,"per_template":20,"exclude":["^/cart","^/checkout"],"wayback":true,"wayback_limit":1000,"delay_ms":500}`),
				Chain:       []string{"web-crawl", "http-exposure", "collect", "markdown-report"},
			},
			{
				Title:       "Tecnologie di ogni pagina di un portale interno",
				Description: "Su un portale interno con certificato aziendale non verificabile: profondità 2, una pagina per giro a web-fingerprint, che riconosce CMS, framework e librerie e ne verifica la fine del supporto.",
				Config:      json.RawMessage(`{"url":"https://intranet.example.local/","max_depth":2,"max_pages":50,"insecure_tls":true}`),
				Chain:       []string{"web-crawl", "web-fingerprint", "collect", "remediation-advisor"},
			},
		},
		// net:public e net:private: visita l'URL della config o del nodo a monte,
		// e con wayback interroga web.archive.org; intrusive perché scarica fino a
		// max_pages pagine, robots.txt e sitemap, molte richieste al sito.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
	}
}

func (webcrawl) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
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
	if o.Base, err = NormalizzaURL(grezza, o.MantieniQuery); err != nil {
		return plugincontract.Output{}, err
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %s", pulisci(err))
	}

	c := nuovoCrawler(o)
	esito := c.Visita(ctx)
	// Annullamento dall'esterno: l'esito parziale non vale come visita.
	if ctx.Err() != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %s", pulisci(ctx.Err()))
	}
	return esito.output(o.Itera), nil
}

var Plugin plugincontract.Plugin = webcrawl{}

func main() { serve.Serve(Plugin) }
