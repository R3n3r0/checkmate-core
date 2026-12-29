package main

import (
	"net/netip"
	"sync"
)

// Conteggio riassume una sonda.
type Conteggio struct {
	Inviati  int
	Risposte int
	Host     int
	Errore   string
}

// Dispositivo e' cio' che si sa di un indirizzo che ha risposto.
type Dispositivo struct {
	IP         netip.Addr
	Asset      string
	Protocolli map[string]bool
	risposte   map[string]int

	// NBNS
	NetBIOS string
	Gruppo  string
	MAC     string
	Ruoli   []string
	// mDNS
	NomiMDNS []string
	TipiMDNS []string
	Istanze  []IstanzaMDNS
	// SSDP e UPnP
	SSDP       []RispostaSSDP
	UPnP       *DescrittoreUPnP
	ErroreUPnP string
	PortaUPnP  int
	// WS-Discovery
	WSD *RispostaWSD
	// Query emesse, dall'ascolto passivo: protocollo -> nomi.
	Query map[string][]string
}

// Scoperta raccoglie l'esito di tutte le sonde.
type Scoperta struct {
	bersagli []bersaglio
	scope    map[netip.Addr]string
	mu       sync.Mutex
	indice   map[netip.Addr]*Dispositivo
	ordine   []netip.Addr

	Conteggi map[string]*Conteggio
	Passivo  *Passivo
	Avvisi   []string
}

// inScope dice se ip e' fra i bersagli e con quale asset. Legge solo una
// mappa costruita prima di partire: si chiama anche dall'ascolto passivo.
func (sc *Scoperta) inScope(ip netip.Addr) (string, bool) {
	a, ok := sc.scope[ip]
	return a, ok
}

func (sc *Scoperta) prepara() {
	sc.scope = make(map[netip.Addr]string, len(sc.bersagli))
	for _, b := range sc.bersagli {
		sc.scope[b.ip] = b.asset
	}
	sc.Conteggi = map[string]*Conteggio{}
}

// dispositivo ritorna (creandolo) il dispositivo di ip. Chi chiama tiene sc.mu.
func (sc *Scoperta) dispositivo(ip netip.Addr) *Dispositivo {
	if d, ok := sc.indice[ip]; ok {
		return d
	}
	d := &Dispositivo{IP: ip, Asset: sc.scope[ip], Protocolli: map[string]bool{}, risposte: map[string]int{}}
	sc.indice[ip] = d
	sc.ordine = append(sc.ordine, ip)
	return d
}
