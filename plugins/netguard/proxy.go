package netguard

// Il proxy netguard locale serve ai binari esterni che fanno rete da soli
// (trivy, nuclei, in futuro ZAP e Chromium): il loro traffico non passa dal
// Dialer di questo package, e il controllo fatto dal plugin prima di lanciarli
// vede solo la destinazione dichiarata, risolta una volta. Un redirect, un
// DNS che cambia risposta o un registry che rimanda i layer a un altro host
// arrivano dove vogliono.
//
// L'host avvia un Proxy per ogni esecuzione di un plugin che lo chiede
// (Manifest.NetguardProxy), in ascolto su 127.0.0.1 con una porta e una
// credenziale casuali, e ne passa la URL al plugin in Input.Proxy. Il plugin la
// consegna allo strumento (ProxyEnv per HTTP_PROXY e HTTPS_PROXY). Il proxy
// apre ogni connessione con il Dialer controllato: CONNECT per HTTPS e
// qualunque tunnel TCP, forward per le richieste HTTP in chiaro. A fine
// esecuzione l'host lo chiude, con i tunnel ancora aperti. Con gli ambiti
// autorizzati dell'esecuzione (OpzioniProxy.Ambito) il proxy rifiuta anche
// gli host fuori, come il Dialer del plugin (ambito.go).
//
// Limite: il proxy e' cooperativo. Il plugin non ha un namespace di rete suo,
// e uno strumento che ignora le variabili di proxy (o una connessione non
// HTTP, come i template network di nuclei) esce senza passarci. Le richieste
// verso localhost e 127.0.0.1 non passano mai dal proxy (e' una regola della
// libreria standard di Go): con NETGUARD_BLOCK_PRIVATE vanno rifiutate dal
// plugin prima di lanciare lo strumento.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"sync"
	"sync/atomic"
	"time"
)

// Tetti e default del proxy.
const (
	// ProxyMaxConnessioni e' il default delle connessioni contemporanee: trivy
	// scarica i layer di un'immagine in parallelo, ma resta sotto la decina.
	ProxyMaxConnessioni = 64
	// proxyMassimoConnessioni e' il tetto di MaxConnessioni.
	proxyMassimoConnessioni = 1024
	proxyTimeoutDial        = 15 * time.Second
	// proxyInattivita chiude un tunnel senza traffico in nessuna delle due
	// direzioni: uno strumento appeso non tiene aperta una connessione per
	// tutta la durata del nodo.
	proxyInattivita = 5 * time.Minute
	// proxyUtente e' il nome utente della credenziale: conta solo il token.
	proxyUtente = "checkmate"
	// maxRifiutateRicordate limita le destinazioni rifiutate tenute nelle
	// statistiche, che l'host scrive nel log.
	maxRifiutateRicordate = 10
)

// OpzioniProxy configura un Proxy. Lo zero vale i default.
type OpzioniProxy struct {
	// MaxConnessioni sono le connessioni contemporanee ammesse; oltre, il
	// proxy risponde 503. 0 = ProxyMaxConnessioni, massimo 1024.
	MaxConnessioni int
	// TimeoutDial limita l'apertura di una connessione. 0 = 15 secondi.
	TimeoutDial time.Duration
	// Inattivita chiude un tunnel fermo da tanto. 0 = 5 minuti.
	Inattivita time.Duration
	// Ambito, se non nil, sono gli ambiti autorizzati dell'esecuzione
	// (ambito.go): CONNECT e forward verso un host fuori si rifiutano con
	// 403 in "applica", si contano in "registra". Il proxy non usa mai
	// l'ambito del processo (AmbitoCorrente): vive nell'host, dove girano
	// piu' esecuzioni insieme.
	Ambito *Ambito
	// Listener, se non nil, e' il listener gia' bindato su cui il proxy
	// ascolta, invece di aprirne uno su 127.0.0.1:0. Serve al confinamento via
	// network namespace: l'host binda il listener DENTRO il netns del plugin
	// (pluginhost/netns_linux.go) e lo passa qui, cosi' l'unica uscita del
	// netns e' il proxy. URL/Indirizzo derivano da Listener.Addr(); Close lo
	// chiude.
	Listener net.Listener
}

// StatisticheProxy riassume cosa e' passato da un Proxy.
type StatisticheProxy struct {
	// Connessioni sono le connessioni aperte verso una destinazione.
	Connessioni int64
	// Rifiutate sono le richieste fermate da netguard.
	Rifiutate int64
	// Destinazioni sono le prime destinazioni rifiutate, come host:porta:
	// mai path o query, che possono contenere un token.
	Destinazioni []string
	// FuoriAmbito sono le connessioni fuori dall'ambito lasciate passare
	// perche' l'ambito e' in "registra"; DestinazioniFuoriAmbito i primi
	// host.
	FuoriAmbito             int64
	DestinazioniFuoriAmbito []string
}

// Proxy e' un proxy HTTP locale che applica netguard a ogni connessione.
type Proxy struct {
	ln    net.Listener
	srv   *http.Server
	token string
	opz   OpzioniProxy
	dial  func(ctx context.Context, network, addr string) (net.Conn, error)
	rp    *httputil.ReverseProxy
	slot  chan struct{}

	connessioni atomic.Int64
	rifiutate   atomic.Int64
	fuoriAmbito atomic.Int64

	mu           sync.Mutex
	chiuso       bool
	tunnel       map[net.Conn]struct{}
	destinazioni []string
	fuoriVisti   []string
	wg           sync.WaitGroup
}

// AvviaProxy apre il proxy su una porta casuale di 127.0.0.1 e comincia a
// servire. Va chiuso con Close.
func AvviaProxy(opz OpzioniProxy) (*Proxy, error) {
	if opz.MaxConnessioni == 0 {
		opz.MaxConnessioni = ProxyMaxConnessioni
	}
	if opz.MaxConnessioni < 1 || opz.MaxConnessioni > proxyMassimoConnessioni {
		return nil, fmt.Errorf("MaxConnessioni %d fuori scala (1-%d)", opz.MaxConnessioni, proxyMassimoConnessioni)
	}
	if opz.TimeoutDial <= 0 {
		opz.TimeoutDial = proxyTimeoutDial
	}
	if opz.Inattivita <= 0 {
		opz.Inattivita = proxyInattivita
	}
	segreto := make([]byte, 24)
	if _, err := rand.Read(segreto); err != nil {
		return nil, fmt.Errorf("credenziale del proxy: %w", err)
	}
	// Con un listener fornito (confinamento via netns) si ascolta su quello,
	// altrimenti si apre su una porta casuale di loopback come sempre.
	ln := opz.Listener
	if ln == nil {
		var err error
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, fmt.Errorf("ascolto del proxy netguard: %w", err)
		}
	}
	p := &Proxy{
		ln:     ln,
		token:  hex.EncodeToString(segreto),
		opz:    opz,
		dial:   nil,
		slot:   make(chan struct{}, opz.MaxConnessioni),
		tunnel: map[net.Conn]struct{}{},
	}
	ambito := opz.Ambito
	p.dial = nuovoDialer(opz.TimeoutDial, func() *Ambito { return ambito }, p.registraFuori).DialContext
	t := Transport()
	t.DialContext = p.dialConteggiato
	t.MaxIdleConnsPerHost = 4
	p.rp = &httputil.ReverseProxy{
		// La URL della richiesta a un proxy e' gia' assoluta: si inoltra
		// com'e'. Rewrite (e non Director) non aggiunge X-Forwarded-For: la
		// destinazione non deve sapere nulla dello scanner.
		Rewrite:      func(r *httputil.ProxyRequest) { r.Out.Host = r.In.Host },
		Transport:    t,
		ErrorHandler: p.erroreForward,
	}
	p.srv = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		// Gli errori di rete dei client (connessioni chiuse a meta') non
		// interessano a nessuno, e il log di default finirebbe sullo stderr
		// del processo.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go func() { _ = p.srv.Serve(ln) }()
	return p, nil
}
