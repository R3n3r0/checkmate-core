// web-screenshot fotografa le pagine web con Chromium headless
// (chrome-headless-shell): una vista di com'e' fatto un sito, per chi deve
// riconoscere a colpo d'occhio un pannello, una pagina di default o un sito
// dimenticato fra le centinaia che la discovery trova.
//
// E' una vista, non uno scanner: non emette finding. I pannelli esposti li
// riconosce auth-surface (ROADMAP-PLUGINS.md, §3); qui c'e' solo l'immagine.
//
// E' uscito dal tier "Da valutare" alle tre condizioni della roadmap (4.4):
//
//   - proxy netguard: Chromium apre le connessioni da se' e senza proxy
//     aggirerebbe netguard. Il manifest chiede il proxy (NetguardProxy) e,
//     se l'host non lo da', il plugin si rifiuta di partire. Ogni
//     connessione del browser, redirect, script, immagini e iframe compresi,
//     passa dal proxy e quindi dalle regole di netguard sull'indirizzo
//     risolto in quel momento (browser.go per le altre difese);
//   - rootfs opzionale: chrome-headless-shell (circa 300 MB con le librerie)
//     non e' nell'immagine di default. Lo aggiunge la build con
//     WEB_SCREENSHOT=1, nel rootfs del solo web-screenshot; senza, il
//     binario del plugin non e' nell'immagine;
//   - profilo Docker: Chromium non parte con i 512 MiB di RLIMIT_DATA dei
//     default dell'host. L'immagine Docker ne da' 2048 (PLUGIN_MEMORY_MB); il
//     plugin controlla il limite e con meno di minMemoriaMB si ferma con un
//     errore che dice cosa cambiare.
//
// Il browser esegue JavaScript non fidato delle pagine (spegnibile con
// javascript: false). Lo confinano il sandbox dell'host, il proxy e un
// browser context nuovo per ogni URL; il plugin intercetta ogni richiesta
// (Fetch) e ferma gli schemi diversi da http e https e le pagine che fanno
// piu' di max_requests richieste. Alle richieste di autenticazione dei siti
// risponde sempre di no: nessuna credenziale viene provata.
package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type webscreenshot struct{}

func (webscreenshot) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "web-screenshot",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryWebAppScan,
		Description: "Fotografa le pagine web con Chromium headless, con tutto il traffico del browser nel proxy netguard: la console mostra le immagini, con titolo, stato HTTP e URL finale. Una vista, senza finding. Richiede il rootfs con chrome-headless-shell (immagine Docker con WEB_SCREENSHOT=1).",
		Requires:    []string{percorsoChromium},
		// Senza proxy Chromium aggirerebbe netguard: il plugin non parte.
		NetguardProxy: true,
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "urls":{"type":"array","items":{"type":"string"},"maxItems":50,"title":"URL","description":"http o https. Vuoto = prese dal nodo a monte. Query e frammento si scartano"},
    "url_path":{"type":"string","title":"URL dal dato","description":"Campo da cui leggere la URL se in ingresso arrivano oggetti, es. url"},
    "width":{"type":"integer","title":"Larghezza (px)","default":1280,"minimum":320,"maximum":1920},
    "height":{"type":"integer","title":"Altezza (px)","default":800,"minimum":240,"maximum":1600},
    "full_page":{"type":"boolean","title":"Pagina intera","default":false,"description":"Tutta l'altezza della pagina, fino a 6000 px"},
    "format":{"type":"string","enum":["jpeg","png"],"default":"jpeg","title":"Formato"},
    "quality":{"type":"integer","title":"Qualità JPEG","default":60,"minimum":10,"maximum":95},
    "wait_ms":{"type":"integer","title":"Attesa dopo il caricamento (ms)","default":1000,"minimum":0,"maximum":10000,"description":"Per le pagine che disegnano dopo l'evento load"},
    "page_timeout_ms":{"type":"integer","title":"Timeout per pagina (ms)","default":20000,"minimum":1000,"maximum":60000},
    "javascript":{"type":"boolean","title":"JavaScript","default":true,"description":"Spento, le pagine che si disegnano con JavaScript restano vuote ma il browser non esegue codice del sito"},
    "ignore_tls_errors":{"type":"boolean","title":"Ignora gli errori TLS","default":false,"description":"Fotografa anche i siti con certificato scaduto o autofirmato (pannelli interni)"},
    "max_urls":{"type":"integer","title":"Massimo URL","default":10,"minimum":1,"maximum":50,"description":"Oltre, il nodo fallisce: meglio restringere a monte"},
    "max_requests":{"type":"integer","title":"Richieste per pagina","default":300,"minimum":1,"maximum":2000,"description":"Oltre, le richieste della pagina vengono bloccate"},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":300000,"minimum":1,"maximum":540000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "url", Type: plugincontract.TypeAny, Description: "URL da fotografare: stringa, lista, oggetti con url (vedi url_path), le urls di surface-scope o una pagina di web-crawl"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: plugincontract.TypeAny, Description: "Una riga per URL: url, final_url, status, title, sha256, bytes, error. Le immagini sono solo nella vista"},
			{Name: "summary", Type: plugincontract.TypeAny, Description: "URL fotografate e fallite, richieste bloccate, avvisi"},
		},
		UI: plugincontract.ResultUI{Type: "gallery", Columns: []string{"url", "final_url", "status", "title", "error"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Com'è fatto ogni sito nello scope",
				Description: "surface-scope deriva https://<nome> per i nomi nello scope e passa la lista intera: la console mostra una galleria con un'immagine per sito, titolo e stato HTTP. Serve a riconoscere in pochi secondi pagine di default, pannelli e siti dimenticati.",
				Config:      json.RawMessage(`{"max_urls":50,"wait_ms":1500}`),
				Chain:       []string{"subdomain-enum", "surface-scope", "web-screenshot"},
			},
			{
				Title:       "Pannelli interni con certificato autofirmato, senza JavaScript",
				Description: "Due console di amministrazione interne con un certificato autofirmato: ignore_tls_errors le fotografa lo stesso, e con JavaScript spento il browser non esegue il codice dei pannelli. La pagina intera, in PNG.",
				Config:      json.RawMessage(`{"urls":["https://10.0.20.15:8443/","https://nas.internal.example:5001/"],"ignore_tls_errors":true,"javascript":false,"full_page":true,"format":"png"}`),
				Chain:       []string{"web-screenshot", "auth-surface"},
			},
			{
				Title:       "Una pagina per giro dal crawler",
				Description: "web-crawl itera una pagina alla volta sulla porta page; con url_path url il nodo ne fotografa una per giro e collect riunisce le righe. Le richieste di ogni pagina sono al massimo 150.",
				Config:      json.RawMessage(`{"url_path":"url","max_urls":1,"max_requests":150,"page_timeout_ms":15000}`),
				Chain:       []string{"web-crawl", "web-screenshot", "collect"},
			},
		},
		// net:public e net:private: Chromium apre gli URL della config o del nodo
		// a monte, attraverso il proxy netguard. Carica la pagina come un browser,
		// quindi niente intrusive.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate},
	}
}

func main() { serve.Serve(webscreenshot{}) }
