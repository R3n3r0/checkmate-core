//go:build linux

package pluginhost

import (
	"errors"
	"fmt"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugins/netguard"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// dnsForwarder inoltra le query DNS ricevute su 127.0.0.1:53 nel netns del
// plugin verso il resolver del container, dal netns dell'host. Serve agli
// strumenti che risolvono da sé: gli strumenti HTTP passano invece il nome al
// proxy (CONNECT), che risolve lato host.
type dnsForwarder struct {
	conn     *net.UDPConn // legato al netns del plugin
	upstream string       // resolver del container (netns dell'host)
	slot     chan struct{}
	chiuso   atomic.Bool
	// ambito, se non nil, attiva il filtro della modalità NetnsAmbito: il
	// forwarder risponde solo per i nomi in ambito e aggiunge al set nft gli IP
	// risolti. nil in NetnsProxy (inoltro cieco).
	ambito *netnsHandle
}

// maxQueryDNSParallele limita le query in volo, così uno strumento che martella
// il resolver non fa esplodere le goroutine dell'host.
const maxQueryDNSParallele = 64

// avviaDNSForwarder avvia il forwarder su conn (legato al netns del plugin). Con
// filtro non nil (modalità ambito) filtra le query per ambito e popola il set
// nft; con nil (modalità proxy) inoltra senza filtrare.
func avviaDNSForwarder(conn *net.UDPConn, filtro *netnsHandle) *dnsForwarder {
	f := &dnsForwarder{
		conn:     conn,
		upstream: risolviUpstreamDNS(),
		slot:     make(chan struct{}, maxQueryDNSParallele),
		ambito:   filtro,
	}
	go f.servi()
	return f
}

func (f *dnsForwarder) servi() {
	buf := make([]byte, 512)
	for {
		n, addr, err := f.conn.ReadFromUDP(buf)
		if err != nil {
			if f.chiuso.Load() {
				return
			}
			// Un errore non da chiusura ferma il forwarder: senza DNS gli
			// strumenti che risolvono da sé falliscono, ma il resto regge.
			logger.LogInfo(fmt.Sprintf("netns: forwarder DNS fermato: %v", err))
			return
		}
		q := make([]byte, n)
		copy(q, buf[:n])
		select {
		case f.slot <- struct{}{}:
			go func() {
				defer func() { <-f.slot }()
				f.inoltra(q, addr)
			}()
		default:
			// Troppe query in volo: si lascia cadere (il client ritenta).
		}
	}
}

func (f *dnsForwarder) inoltra(q []byte, addr *net.UDPAddr) {
	// Modalità ambito: solo i nomi in ambito si risolvono. Un nome fuori riceve
	// REFUSED (lo strumento non ottiene nemmeno l'IP). In "registra" non si
	// filtra (si lascia risolvere, come netguard che non blocca in registra).
	var ambito *netguard.Ambito
	if f.ambito != nil {
		ambito = f.ambito.ambito.Load()
		if ambito != nil && !ambito.Registra() {
			if nome, ok := nomeDomandaDNS(q); ok && !ambito.Ammette(nome) {
				if rifiuto := rispostaRifiutataDNS(q); rifiuto != nil {
					_, _ = f.conn.WriteToUDP(rifiuto, addr)
				}
				return
			}
		}
	}

	c, err := net.DialTimeout("udp", f.upstream, 3*time.Second)
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(q); err != nil {
		return
	}
	resp := make([]byte, 1500)
	n, err := c.Read(resp)
	if err != nil {
		return
	}
	// Modalità ambito: gli IP effettivamente consegnati allo strumento entrano
	// nel set nft con un timeout breve, così la connessione verso quell'IP è
	// ammessa anche se il nome non era pre-risolvibile (*.dominio) o risolve in
	// un IP diverso da quello del setup (niente finestra di rebinding).
	if f.ambito != nil {
		for _, ip := range indirizziRispostaDNS(resp[:n]) {
			f.ambito.aggiungiElementoSet(ip)
		}
	}
	_, _ = f.conn.WriteToUDP(resp[:n], addr)
}

// rispostaRifiutataDNS costruisce una risposta REFUSED alla query q: copia
// l'header e la domanda, alza QR, mette rcode 5 e azzera i contatori delle
// risposte. nil se q è troppo corta per essere una query valida.
func rispostaRifiutataDNS(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	resp := make([]byte, len(q))
	copy(resp, q)
	resp[2] |= 0x80                   // QR = risposta
	resp[3] = (resp[3] & 0xf0) | 0x05 // RCODE = REFUSED
	// ANCOUNT / NSCOUNT / ARCOUNT = 0; QDCOUNT resta.
	resp[6], resp[7] = 0, 0
	resp[8], resp[9] = 0, 0
	resp[10], resp[11] = 0, 0
	return resp
}

func (f *dnsForwarder) chiudi() {
	if f == nil {
		return
	}
	f.chiuso.Store(true)
	if f.conn != nil {
		_ = f.conn.Close()
	}
}

// risolviUpstreamDNS legge il primo nameserver di /etc/resolv.conf dell'host
// (con docker compose è 127.0.0.11); in mancanza ripiega su quel valore.
func risolviUpstreamDNS() string {
	const def = "127.0.0.11:53"
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return def
	}
	for _, riga := range strings.Split(string(data), "\n") {
		riga = strings.TrimSpace(riga)
		if !strings.HasPrefix(riga, "nameserver") {
			continue
		}
		campi := strings.Fields(riga)
		if len(campi) >= 2 {
			return net.JoinHostPort(campi[1], "53")
		}
	}
	return def
}

// attendiNetns blocca il trampolino finché l'host non dà il via libera sulla
// pipe (fd passato in GOVA_PLUGIN_NETNS_FD). Un EOF o un byte diverso da 'G'
// significa che l'host ha annullato la preparazione: errore fatale, il
// trampolino esce e il runner ripiega su NetnsOff.
func attendiNetns(fdStr string) error {
	fd, err := strconv.Atoi(fdStr)
	if err != nil {
		return fmt.Errorf("fd di sincronizzazione del netns non valido: %q", fdStr)
	}
	f := os.NewFile(uintptr(fd), "netns-sync")
	if f == nil {
		return fmt.Errorf("fd di sincronizzazione del netns %d non valido", fd)
	}
	defer f.Close()
	b := make([]byte, 1)
	n, err := f.Read(b)
	if err != nil || n != 1 || b[0] != 'G' {
		return errors.New("l'host ha annullato la preparazione del netns")
	}
	return nil
}
