package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
)

func (browsercrawl) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "browser-crawl",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryWebAppScan,
		Description: "Visita un sito con un browser reale (Chromium headless) sullo stesso host ed eseguendo il JavaScript: pagine, script, form ed endpoint anche delle single-page application. Traffico dal proxy netguard, solo GET, nessun form inviato, robots rispettato. Non emette finding.",
		Requires:    []string{percorsoChromium},
		// Senza proxy Chromium aggirerebbe netguard: il plugin non parte.
		// NetguardProxy (NON RawNetwork) cade su NetnsProxy, loopback-only.
		NetguardProxy: true,
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "url":{"type":"string","title":"URL di partenza","description":"Senza schema si assume https. Vuoto = presa dal nodo a monte"},
    "url_path":{"type":"string","title":"URL dal dato","description":"Campo da cui leggerla se in ingresso arriva un oggetto, es. url"},
    "max_pages":{"type":"integer","title":"Pagine massime","default":50,"minimum":1,"maximum":500,"description":"Il browser è pesante: tieni il numero basso"},
    "max_depth":{"type":"integer","title":"Profondità massima","default":3,"minimum":0,"maximum":10,"description":"Salti di link dalla URL di partenza. 0 = solo la pagina di partenza"},
    "per_template":{"type":"integer","title":"URL per modello di percorso","default":20,"minimum":1,"maximum":200,"description":"Le URL con numeri, UUID o hash nel percorso sono raggruppate per modello (/prodotti/{id}): oltre questo numero non vengono visitate"},
    "max_requests":{"type":"integer","title":"Richieste per pagina","default":300,"minimum":1,"maximum":2000,"description":"Oltre, le sotto-richieste della pagina vengono bloccate"},
    "respect_robots":{"type":"boolean","title":"Rispetta robots.txt","default":true,"description":"I percorsi vietati non vengono visitati, ma compaiono comunque negli endpoint"},
    "exclude":{"type":"array","title":"Percorsi da escludere","items":{"type":"string","maxLength":500},"maxItems":50,"description":"Espressioni regolari RE2 sul percorso, es. ^/admin"},
    "keep_query":{"type":"boolean","title":"Conserva la query","default":false,"description":"Di default la query si toglie: i nomi dei parametri restano negli endpoint, i valori (che possono essere token) no"},
    "iterate":{"type":"boolean","title":"Un giro per pagina","default":true,"description":"Se attivo i nodi a valle ricevono una pagina alla volta sulla porta page; se spento ricevono le liste intere"},
    "delay_ms":{"type":"integer","title":"Pausa fra le pagine (ms)","default":500,"minimum":0,"maximum":10000},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":180000,"minimum":1,"maximum":540000,"description":"Durata massima della visita: allo scadere si tiene quanto trovato"},
    "page_timeout_ms":{"type":"integer","title":"Timeout per pagina (ms)","default":20000,"minimum":1000,"maximum":60000},
    "wait_ms":{"type":"integer","title":"Attesa dopo il caricamento (ms)","default":1000,"minimum":0,"maximum":10000,"description":"Per le pagine che costruiscono i link dopo l'evento load"},
    "javascript":{"type":"boolean","title":"JavaScript","default":true,"description":"Spento, le pagine che si disegnano con JavaScript restano vuote ma il browser non esegue codice del sito"},
    "width":{"type":"integer","title":"Larghezza (px)","default":1280,"minimum":320,"maximum":1920},
    "height":{"type":"integer","title":"Altezza (px)","default":800,"minimum":240,"maximum":1600},
    "ignore_tls_errors":{"type":"boolean","title":"Ignora gli errori TLS","default":false,"description":"Visita anche i siti con certificato scaduto o autofirmato (portali interni)"},
    "login":{"type":"object","title":"Login host-bound","description":"Per entrare nell'area autenticata. I segreti si indicano per NOME di variabile d'ambiente (mai il valore) e devono essere legati all'host di partenza in PLUGIN_SECRET_HOSTS. Un CAPTCHA/MFA dal vivo non viene mai risolto: si emette un finding che chiede l'intervento di una persona","properties":{
      "username_env":{"type":"string","title":"Variabile con lo username","description":"Credenziale HTTP Basic/Digest del proprietario"},
      "password_env":{"type":"string","title":"Variabile con la password","description":"Credenziale HTTP Basic/Digest del proprietario, legata all'host"},
      "session_env":{"type":"string","title":"Variabile con la sessione","description":"Sessione gia' autenticata consegnata dal cliente, JSON {\"cookies\":[{name,value,domain,path,secure,httpOnly}]}, legata all'host"},
      "bypass_header":{"type":"string","title":"Header di bypass","description":"Nome dell'header di bypass che l'app del cliente riconosce (lo si presenta soltanto)"},
      "bypass_value_env":{"type":"string","title":"Variabile col valore del bypass","description":"Valore del token di bypass, legato all'host"}
    }}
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
			{Name: "endpoints", Type: plugincontract.TypeAny, Description: "URL dello stesso host trovate ma non necessariamente visitate (link, robots, form), con i nomi dei parametri"},
			{Name: "hosts", Type: plugincontract.TypeAny, Description: "Altri host raggiunti dai link delle pagine (scoperta di superficie): non vengono visitati"},
			{Name: "count", Type: "number", Description: "Numero di pagine visitate"},
			{Name: "result", Type: plugincontract.TypeAny, Description: "Riepilogo: richieste, URL saltate e perché, avvisi"},
			// Unico finding emesso: l'alert «serve interazione umana» davanti a
			// un CAPTCHA/MFA dal vivo (login.go). Mai valori di segreti. Il layer
			// di conoscenza lo ingerisce dal flow senza wiring extra.
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Alert «serve interazione umana» per le pagine con CAPTCHA/MFA dal vivo (mai risolti): la persona risolve e ri-consegna la sessione"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"url", "status", "depth", "title", "template", "source"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Header di sicurezza su ogni pagina di una SPA",
				Description: "browser-crawl rende le pagine con il JavaScript e manda a valle una pagina per giro: http-headers e web-misconfig girano su ciascuna, collect raccoglie i finding e finding-correlate li raggruppa per host.",
				Config:      json.RawMessage(`{"url":"https://app.example.com/","max_pages":50}`),
				Chain:       []string{"browser-crawl", "http-headers", "collect", "finding-correlate"},
			},
			{
				Title:       "Segreti negli script di una web app moderna",
				Description: "Con iterate spento le liste arrivano intere: l'uscita scripts, con gli script di tutte le pagine rese dal browser (anche quelli caricati a runtime), va a js-secrets, che li scarica e cerca segreti e source map.",
				Config:      json.RawMessage(`{"url":"https://console.example.com/","max_pages":80,"iterate":false}`),
				Chain:       []string{"browser-crawl", "js-secrets", "finding-filter", "notify"},
			},
			{
				Title:       "Portale interno con certificato aziendale",
				Description: "Su un portale interno con certificato non verificabile: profondità 2, una pagina per giro a web-screenshot, che ne fotografa l'aspetto. ignore_tls_errors lo visita lo stesso.",
				Config:      json.RawMessage(`{"url":"https://intranet.example.local/","max_depth":2,"max_pages":40,"ignore_tls_errors":true}`),
				Chain:       []string{"browser-crawl", "web-screenshot"},
			},
		},
		// net:public e net:private: visita l'URL della config o del nodo a monte,
		// pubblico o interno, attraverso il proxy netguard. intrusive: rende fino a
		// max_pages pagine, molte richieste al sito. secrets: le credenziali di
		// login host-bound (login.go), legate all'host in PLUGIN_SECRET_HOSTS.
		Effects: []plugincontract.Effect{
			plugincontract.EffectNetPublic,
			plugincontract.EffectNetPrivate,
			plugincontract.EffectIntrusive,
			plugincontract.EffectSecrets,
		},
	}
}
