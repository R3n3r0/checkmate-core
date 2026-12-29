//go:build linux

package pluginhost

import (
	"net"
	"os"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Il browser di browser-crawl gira dietro NetnsProxy: il suo netns e'
// loopback-only, l'unica uscita e' il proxy netguard su 127.0.0.1. Da li'
// nessuna connessione diretta esce — ne' verso host fuori ambito, ne' verso i
// metadata del cloud — e QUIC/UDP falliscono, perche' aprirebbero socket UDP
// fuori dal proxy HTTP (browser.go li spegne comunque, ma il confinamento di
// rete e' quello che li rende impossibili).
//
// Questo test prova l'invariante fail-closed entrando in un netns di rete
// nuovo (come quello che l'host prepara per il browser, prima di collegarci la
// veth del proxy): senza rotte ne' interfacce su, ogni tentativo di uscire
// direttamente deve fallire. Serve CAP_SYS_ADMIN per unshare(CLONE_NEWNET):
// senza, si salta (il confinamento vero si prova in Docker, host con
// SYS_ADMIN). Il thread che fa l'unshare non torna al netns dell'host e non
// viene sbloccato: la goroutine termina e il runtime lo scarta, come in
// conNetns sugli errori.
func TestNetnsBrowserFailClosed(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("richiede privilegi (CAP_SYS_ADMIN per unshare del netns): si prova in Docker")
	}

	type esito struct {
		skip     string
		udp      error
		metadata error
		quic     error
	}
	ch := make(chan esito, 1)
	go func() {
		runtime.LockOSThread() // thread scartato dopo l'unshare: non si sblocca
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			ch <- esito{skip: err.Error()}
			return
		}
		// Netns nuovo, come quello del browser prima del proxy: solo lo (giu'),
		// nessuna rotta. Ogni uscita diretta deve fallire.
		d := net.Dialer{Timeout: 2 * time.Second}
		cUDP, eUDP := d.Dial("udp", "1.1.1.1:53")
		if cUDP != nil {
			_ = cUDP.Close()
		}
		cMeta, eMeta := d.Dial("tcp", "169.254.169.254:80")
		if cMeta != nil {
			_ = cMeta.Close()
		}
		cQUIC, eQUIC := d.Dial("udp", "8.8.8.8:443")
		if cQUIC != nil {
			_ = cQUIC.Close()
		}
		ch <- esito{udp: eUDP, metadata: eMeta, quic: eQUIC}
	}()
	e := <-ch

	if e.skip != "" {
		t.Skipf("unshare del netns non consentito qui (%s): si prova in Docker con SYS_ADMIN", e.skip)
	}
	if e.udp == nil {
		t.Error("UDP fuori ambito: la connessione doveva fallire (fail-closed)")
	}
	if e.metadata == nil {
		t.Error("metadata del cloud (169.254.169.254): la connessione doveva fallire")
	}
	if e.quic == nil {
		t.Error("QUIC/UDP (porta 443): il socket doveva fallire")
	}
}
