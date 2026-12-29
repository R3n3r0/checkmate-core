package main

// Avvio di Chromium (chrome-headless-shell) dentro il rootfs del plugin.
//
// Le difese, oltre al sandbox dell'host (chroot, nobody, seccomp, rlimit,
// cgroup), sono tutte nella riga di comando, che non contiene nulla della
// config dell'utente se non la dimensione della finestra:
//
//   - --proxy-server verso il proxy netguard dell'esecuzione, senza
//     credenziale (Chromium non la legge dalla URL: arriva con
//     Fetch.authRequired, vedi main.go), e --proxy-bypass-list=<-loopback>,
//     che toglie l'eccezione implicita per localhost: anche 127.0.0.1 passa
//     dal proxy, e con NETGUARD_BLOCK_PRIVATE viene rifiutato li';
//   - --host-resolver-rules="MAP * ~NOTFOUND": Chromium non risolve nessun
//     nome da se'. Con il proxy non ne ha bisogno (il CONNECT porta il nome,
//     lo risolve il proxy); una connessione che provasse a uscire senza
//     proxy non troverebbe l'indirizzo;
//   - WebRTC senza UDP fuori dal proxy, QUIC spento, niente servizi di
//     Google in background (aggiornamenti, metriche, safe browsing);
//   - --remote-debugging-pipe: il protocollo DevTools passa da due pipe, non
//     da una porta TCP che chiunque sulla macchina potrebbe usare;
//   - --no-sandbox e' obbligatorio: il sandbox di Chromium usa i namespace
//     utente, che il filtro seccomp del plugin nega. Il confinamento e'
//     quello del plugin, ed e' per questo che il plugin gira solo nel suo
//     rootfs (Requires);
//   - un profilo nuovo in una cartella temporanea per ogni esecuzione,
//     cancellata alla fine, e un browser context nuovo per ogni URL: niente
//     cookie, cache o storage passano da un sito all'altro o da un run al
//     successivo.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"time"
)

// percorsoChromium e' dove l'immagine Docker mette chrome-headless-shell
// nel rootfs del plugin (Dockerfile, WEB_SCREENSHOT=1). E' anche il
// Requires del manifest: l'host carica il plugin solo se c'e'.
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

// argomenti costruisce la riga di comando. Tutto e' una costante o un
// valore validato: la dimensione della finestra e l'indirizzo del proxy,
// gia' controllato da netguard.ValidaURLProxy.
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
		"--disable-quic",
		"--proxy-server=http://" + o.proxyHost,
		"--proxy-bypass-list=<-loopback>",
		"--host-resolver-rules=MAP * ~NOTFOUND",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--block-new-web-contents",
		"--deny-permission-prompts",
		"--mute-audio", "--hide-scrollbars",
		"--window-size=" + strconv.Itoa(o.larghezza) + "," + strconv.Itoa(o.altezza),
		"about:blank",
	}
}

// browser e' un Chromium avviato con il suo canale DevTools.
type browser struct {
	conn   *cdp
	chiudi func()
	// stderr del browser, per spiegare un avvio fallito.
	stderr func() string
}

// avviaBrowser e' sostituibile nei test, che non hanno Chromium: il
// dialogo DevTools si prova con un browser finto, che e' la parte che si
// sbaglia davvero.
var avviaBrowser = avviaChromium

func avviaChromium(ctx context.Context, o opzioniBrowser) (*browser, error) {
	profilo, err := os.MkdirTemp("", "web-screenshot-")
	if err != nil {
		return nil, fmt.Errorf("cartella del profilo: %w", err)
	}
	pulisci := func() { _ = os.RemoveAll(profilo) }
	// Pipe 3: comandi verso Chromium. Pipe 4: risposte ed eventi.
	cmdR, cmdW, err := os.Pipe()
	if err != nil {
		pulisci()
		return nil, err
	}
	evR, evW, err := os.Pipe()
	if err != nil {
		cmdR.Close()
		cmdW.Close()
		pulisci()
		return nil, err
	}
	cmd := exec.Command(percorsoChromium, argomenti(o, profilo)...)
	cmd.ExtraFiles = []*os.File{cmdR, evW}
	cmd.Dir = profilo
	// L'ambiente del plugin (gia' filtrato dall'host) senza le variabili di
	// proxy: conta solo --proxy-server. HOME e le cartelle XDG nel profilo.
	cmd.Env = append(ambienteSenzaProxy(os.Environ()),
		"HOME="+profilo, "XDG_CONFIG_HOME="+profilo, "XDG_CACHE_HOME="+profilo, "XDG_RUNTIME_DIR="+profilo)
	err1 := &bufferStderr{max: maxStderr}
	cmd.Stdout = io.Discard
	cmd.Stderr = err1
	cmd.SysProcAttr = attributiProcesso()
	if err := cmd.Start(); err != nil {
		cmdR.Close()
		cmdW.Close()
		evR.Close()
		evW.Close()
		pulisci()
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("chrome-headless-shell non trovato in %s: il plugin va eseguito nel suo rootfs (immagine Docker con WEB_SCREENSHOT=1)", percorsoChromium)
		}
		return nil, fmt.Errorf("avvio di Chromium: %v", err)
	}
	cmdR.Close()
	evW.Close()
	conn := nuovoCDP(evR, cmdW)
	finito := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(finito)
	}()
	var una sync.Once
	chiudi := func() {
		una.Do(func() {
			c, cancel := context.WithTimeout(context.Background(), chiusuraAttesa)
			_, _ = conn.Chiama(c, "", "Browser.close", nil)
			cancel()
			cmdW.Close()
			select {
			case <-finito:
			case <-time.After(chiusuraAttesa):
			}
			// I processi figli (renderer, rete) sono nello stesso gruppo.
			uccidiGruppo(cmd.Process.Pid)
			<-finito
			evR.Close()
			pulisci()
		})
	}
	// Il browser e' pronto quando risponde al primo comando.
	c, cancel := context.WithTimeout(ctx, avvioMassimo)
	defer cancel()
	if _, err := conn.Chiama(c, "", "Browser.getVersion", nil); err != nil {
		chiudi()
		return nil, fmt.Errorf("Chromium non risponde (%v): %s", err, tronca(err1.String(), 300))
	}
	return &browser{conn: conn, chiudi: chiudi, stderr: err1.String}, nil
}
