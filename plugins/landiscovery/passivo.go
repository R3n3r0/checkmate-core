package main

// Ascolto passivo, solo con passive: true. Per la durata data il plugin
// riceve le query che gli host del segmento mandano per risolvere nomi:
//
//   - LLMNR (RFC 4795) sul gruppo 224.0.0.252, porta 5355;
//   - NBT-NS (RFC 1002) in broadcast sulla porta 137, che vuole
//     CAP_NET_BIND_SERVICE: il plugin la dichiara nel manifest e
//     l'amministratore la concede a lui solo;
//   - mDNS (RFC 6762) sul gruppo 224.0.0.251, porta 5353.
//
// Chi risolve nomi cosi' accetta la prima risposta che arriva: Responder e
// strumenti simili rispondono al posto del server e raccolgono gli hash
// NTLM. Il plugin non risponde mai: sui socket di ascolto non si scrive
// nulla, e un host che ha risposto a qualcuno non conta come emittente.
//
// Si registrano solo le query degli indirizzi in scope, e di ognuno al
// massimo i primi nomi chiesti.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

const (
	maxNomiQuery   = 10
	maxSorgenti    = 4096
	maxNomeQuery   = 120
	letturaPassiva = time.Second
)

var (
	gruppoLLMNR = net.IPv4(224, 0, 0, 252)
	gruppoMDNS  = net.IPv4(224, 0, 0, 251)
)

// Emittente e' un host che ha mandato query di risoluzione.
type Emittente struct {
	Asset string
	// Query per protocollo: conteggio e primi nomi.
	Conteggi map[string]int
	Nomi     map[string][]string
}

// Passivo e' l'esito dell'ascolto.
type Passivo struct {
	Protocolli []string
	Durata     time.Duration
	// Errori per protocollo: il socket non si e' aperto o la lettura si e'
	// interrotta. Un protocollo con errore non ha esito.
	Errori     map[string]string
	Ricevuti   map[string]int
	FuoriScope int
	Interrotto bool
	mu         sync.Mutex
	Emittenti  map[netip.Addr]*Emittente
	locali     map[netip.Addr]bool
}

// apriAscolto apre il socket di un protocollo. Variabile per i test, che
// non possono unirsi a un gruppo multicast ne' aprire la 137.
var apriAscolto = func(proto string, ifi *net.Interface) (net.PacketConn, error) {
	switch proto {
	case "llmnr":
		return net.ListenMulticastUDP("udp4", ifi, &net.UDPAddr{IP: gruppoLLMNR, Port: portaLLMNR})
	case "mdns":
		return net.ListenMulticastUDP("udp4", ifi, &net.UDPAddr{IP: gruppoMDNS, Port: portaMDNS})
	case "nbns":
		// Le query NBT-NS sono broadcast: arrivano a un socket legato a
		// tutti gli indirizzi sulla 137.
		return net.ListenUDP("udp4", &net.UDPAddr{Port: portaNBNS})
	}
	return nil, fmt.Errorf("protocollo %q sconosciuto", proto)
}

// indirizziLocali sono gli indirizzi dello scanner: le sue query non contano.
var indirizziLocali = func() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out[p.Addr().Unmap()] = true
		}
	}
	return out
}

// Ascolta esegue l'ascolto passivo dei protocolli scelti, in parallelo,
// per o.durata. inScope dice se una sorgente e' fra i bersagli.
func Ascolta(ctx context.Context, o opzioni, inScope func(netip.Addr) (string, bool)) *Passivo {
	p := &Passivo{
		Protocolli: ordinate(o.passivi), Durata: o.durata, Errori: map[string]string{},
		Ricevuti: map[string]int{}, Emittenti: map[netip.Addr]*Emittente{}, locali: indirizziLocali(),
	}
	var ifi *net.Interface
	if o.interfaccia != "" {
		var err error
		if ifi, err = net.InterfaceByName(o.interfaccia); err != nil {
			for _, proto := range p.Protocolli {
				p.Errori[proto] = fmt.Sprintf("interfaccia %q non trovata", o.interfaccia)
			}
			return p
		}
	}
	fine := time.Now().Add(o.durata)
	var wg sync.WaitGroup
	for _, proto := range p.Protocolli {
		conn, err := apriAscolto(proto, ifi)
		if err != nil {
			p.Errori[proto] = motivoAscolto(proto, err)
			continue
		}
		wg.Add(1)
		go func(proto string, conn net.PacketConn) {
			defer wg.Done()
			defer conn.Close()
			p.leggi(ctx, proto, conn, fine, inScope)
		}(proto, conn)
	}
	wg.Wait()
	if ctx.Err() != nil {
		p.Interrotto = true
	}
	return p
}

// motivoAscolto spiega perche' un socket non si e' aperto, con la strada
// per rimediare.
func motivoAscolto(proto string, err error) string {
	switch {
	case errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM):
		if proto == "nbns" {
			return "la porta 137 richiede " + capabilityNB + ": concedila al plugin (PUT /api/plugins/:id/capabilities) o togli nbns da passive_protocols"
		}
		return "permesso negato: " + err.Error()
	case errors.Is(err, syscall.EADDRINUSE):
		return fmt.Sprintf("porta di %s gia' in uso sullo scanner (un altro responder, es. avahi o nmbd)", proto)
	}
	return "socket di ascolto non aperto: " + err.Error()
}

// leggi riceve fino alla fine dell'ascolto. Non scrive mai sul socket.
func (p *Passivo) leggi(ctx context.Context, proto string, conn net.PacketConn, fine time.Time, inScope func(netip.Addr) (string, bool)) {
	buf := make([]byte, maxDatagramma)
	for time.Now().Before(fine) {
		if ctx.Err() != nil {
			return
		}
		scad := time.Now().Add(letturaPassiva)
		if scad.After(fine) {
			scad = fine
		}
		conn.SetReadDeadline(scad)
		n, da, err := conn.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			p.mu.Lock()
			p.Errori[proto] = "lettura interrotta: " + err.Error()
			p.mu.Unlock()
			return
		}
		ua, ok := da.(*net.UDPAddr)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ua.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		nomi, query := interpretaQuery(proto, buf[:n])
		if !query {
			continue
		}
		p.registra(proto, ip, nomi, inScope)
	}
}
