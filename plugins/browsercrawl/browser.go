package main

// Avvio di Chromium (chrome-headless-shell) dentro il rootfs del plugin, per
// il crawl con browser reale. E' lo stesso avvio di web-screenshot
// (plugins/webscreenshot/browser.go): le difese stanno tutte nella riga di
// comando, che non contiene nulla della config dell'utente se non la
// dimensione della finestra.
//
//   - --proxy-server verso il proxy netguard dell'esecuzione, senza
//     credenziale (Chromium non la legge dalla URL: arriva con
//     Fetch.authRequired, vedi crawl.go), e --proxy-bypass-list=<-loopback>,
//     che toglie l'eccezione implicita per localhost: anche 127.0.0.1 passa
//     dal proxy, e con NETGUARD_BLOCK_PRIVATE viene rifiutato li';
//   - --host-resolver-rules="MAP * ~NOTFOUND": Chromium non risolve nessun
//     nome da se'. Con il proxy non ne ha bisogno (il CONNECT porta il nome,
//     lo risolve il proxy); una connessione che provasse a uscire senza
//     proxy non troverebbe l'indirizzo;
//   - QUIC/UDP/WebRTC spenti ESPLICITAMENTE: QUIC e WebRTC aprono socket UDP
//     che non passano dal proxy HTTP e aggirerebbero netguard. Con
//     --disable-quic nessun HTTP/3; con le due webrtc-ip-handling-policy il
//     traffico ICE/STUN non proxato e' negato. In NetnsProxy falliscono
//     comunque (l'unica uscita e' il proxy, fail-closed), ma vanno spenti per
//     non lasciare percorsi di rete fuori controllo;
//   - --remote-debugging-pipe: il protocollo DevTools passa da due pipe, non
//     da una porta TCP che chiunque sulla macchina potrebbe usare;
//   - --no-sandbox e' obbligatorio: il sandbox di Chromium usa i namespace
//     utente, che il filtro seccomp del plugin nega. Il confinamento e'
//     quello del plugin, ed e' per questo che il plugin gira solo nel suo
//     rootfs (Requires);
//   - un profilo nuovo in una cartella temporanea per ogni esecuzione,
//     cancellata alla fine, e un browser context nuovo per ogni URL (crawl.go):
//     niente cookie, cache o storage passano da un sito all'altro.

import (
	"strconv"
	"time"
)

// percorsoChromium e' dove l'immagine Docker mette chrome-headless-shell nel
// rootfs del plugin. E' anche il Requires del manifest: l'host carica il
// plugin solo se c'e'. Stesso percorso di web-screenshot
// (plugins/webscreenshot/browser.go:47), cosi' il rootfs e' condivisibile.
const percorsoChromium = "/opt/chrome-headless-shell/chrome-headless-shell"

const (
	avvioMassimo   = 20 * time.Second
	chiusuraAttesa = 5 * time.Second
	maxStderr      = 16 << 10
)

type opzioniBrowser struct {
	// proxyHost e' host:porta del proxy netguard, senza credenziale.
	proxyHost string
	larghezza int
	altezza   int
}

// argomenti costruisce la riga di comando. Tutto e' una costante o un valore
// validato: la dimensione della finestra e l'indirizzo del proxy, gia'
// controllato da netguard.ValidaURLProxy.
func argomenti(o opzioniBrowser, profilo string) []string {
	return []string{
		"--headless",
		"--remote-debugging-pipe",
		"--user-data-dir=" + profilo,
		"--no-sandbox", "--no-zygote",
		"--disable-dev-shm-usage", "--disable-gpu",
		"--no-first-run", "--no-default-browser-check",
		"--disable-background-networking", "--disable-component-update",
		"--disable-domain-reliability", "--disable-sync", "--disable-default-apps",
		"--disable-extensions", "--disable-breakpad", "--disable-crash-reporter",
		"--disable-client-side-phishing-detection", "--metrics-recording-only",
		"--disable-features=Translate,MediaRouter,OptimizationHints,IsolateOrigins,site-per-process,DialMediaRouteProvider,AutofillServerCommunication,CertificateTransparencyComponentUpdater,InterestFeedContentSuggestions",
		// QUIC/UDP/WebRTC spenti: altrimenti aprirebbero socket UDP fuori dal
		// proxy HTTP e aggirerebbero netguard.
		"--disable-quic",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--proxy-server=http://" + o.proxyHost,
		"--proxy-bypass-list=<-loopback>",
		"--host-resolver-rules=MAP * ~NOTFOUND",
		"--block-new-web-contents",
		"--deny-permission-prompts",
		"--mute-audio", "--hide-scrollbars",
		"--window-size=" + strconv.Itoa(o.larghezza) + "," + strconv.Itoa(o.altezza),
		"about:blank",
	}
}
