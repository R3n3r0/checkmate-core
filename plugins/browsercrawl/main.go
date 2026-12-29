// browser-crawl visita un sito con un browser reale (Chromium headless) e ne
// ricava le pagine, gli script, i form e gli endpoint, come web-crawl ma
// eseguendo il JavaScript: le single-page application e le pagine che
// costruiscono i link a runtime, che un crawler HTTP non vede, qui vengono
// percorse. I plugin web a valle (http-headers, web-misconfig, http-exposure,
// js-secrets, web-screenshot) girano su ogni pagina con le Items.
//
// Il browser apre le connessioni da se': senza proxy aggirerebbe netguard.
// Il manifest chiede il proxy (NetguardProxy) e, se l'host non lo da', il
// plugin si rifiuta di partire. In NetnsProxy l'unica uscita del plugin e' il
// proxy loopback: QUIC/UDP/WebRTC sono spenti esplicitamente (browser.go)
// perche' aprirebbero socket UDP fuori dal proxy. Ogni richiesta del browser
// (documento, script, immagini, iframe, redirect) passa dal proxy e quindi
// dalle regole di netguard sull'indirizzo risolto in quel momento.
//
// E' un nodo di discovery. L'unico finding che emette e' l'alert «serve
// interazione umana» quando incontra un CAPTCHA/MFA dal vivo (login.go): non
// lo risolve mai, lo segnala perche' una persona lo sblocchi e ri-consegni la
// sessione. E' confinato allo STESSO host
// di partenza (schema, host e porta). Solo GET: nessun form viene inviato, le
// URL che sembrano azioni (logout, delete, unsubscribe...) non vengono
// visitate, i percorsi con identificativi (numeri, UUID, hash) sono ridotti a
// un modello e per ogni modello si visitano al massimo per_template URL.
// Rispetta robots.txt. Una pausa fra una pagina e l'altra, tetto max_pages
// sulle pagine e max_requests sulle sotto-richieste di ogni pagina.
//
// Le credenziali verso i siti sono host-bound (login.go): una credenziale,
// una sessione o un token di bypass si usa solo se la variabile che lo
// contiene e' legata all'host di partenza (segreti.Legato); un login verso un
// host non legato fallisce. Senza login, alle richieste di autenticazione dei
// siti si risponde di no, come web-screenshot. La credenziale del proxy
// netguard e' cosa diversa da una credenziale di login.
package main

import (
	"context"
	"fmt"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/netguard"
)

func (browsercrawl) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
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
	// Senza il proxy netguard Chromium farebbe rete da se', senza nessun
	// controllo sulle destinazioni: il plugin non parte.
	if in.Proxy == "" {
		return plugincontract.Output{}, fmt.Errorf("browser-crawl richiede il proxy netguard dell'host (PLUGIN_NETGUARD_PROXY non deve essere 0): senza, Chromium aggirerebbe netguard")
	}
	if err := netguard.ValidaURLProxy(in.Proxy); err != nil {
		return plugincontract.Output{}, err
	}
	host, utente, token, err := credenzialiProxy(in.Proxy)
	if err != nil {
		return plugincontract.Output{}, err
	}
	// Login host-bound (login.go): il legame nome->host si verifica qui, PRIMA
	// di avviare il browser. Un login verso un host non legato fa fallire
	// l'esecuzione, non «ci prova comunque».
	lg, err := preparaLogin(cfg.Login, o.Base)
	if err != nil {
		return plugincontract.Output{}, oscura(err, in.Proxy, token)
	}
	if mb, ok := memoriaMB(); ok && mb < minMemoriaMB {
		return plugincontract.Output{}, fmt.Errorf("Chromium ha bisogno di almeno %d MiB di memoria per processo, il plugin ne ha %d: alza PLUGIN_MEMORY_MB (l'immagine Docker usa 2048)", minMemoriaMB, mb)
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %s", pulisci(err))
	}

	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()

	b, err := avviaBrowser(ctx, opzioniBrowser{proxyHost: host, larghezza: o.Larghezza, altezza: o.Altezza})
	if err != nil {
		return plugincontract.Output{}, oscura(err, in.Proxy, token)
	}
	defer b.chiudi()

	daOscurare := append([]string{in.Proxy, token}, segretiLogin(lg)...)
	nav := &navBrowser{conn: b.conn, o: o, utente: utente, token: token, proxy: in.Proxy, login: lg, segreti: daOscurare}
	c := nuovoCrawler(o, nav, in.Proxy)
	c.login = lg
	esito := c.Visita(ctx)
	if b.conn.Chiuso() {
		return plugincontract.Output{}, fmt.Errorf("Chromium si è chiuso durante il crawl: memoria o processi insufficienti? %s", tronca(b.stderr(), 200))
	}
	return esito.output(o.Itera, daOscurare...), nil
}

// segretiLogin ritorna i valori dei segreti del login, da oscurare.
func segretiLogin(l *login) []string {
	if l == nil {
		return nil
	}
	return l.segreti
}

var Plugin plugincontract.Plugin = browsercrawl{}

func main() { serve.Serve(Plugin) }
