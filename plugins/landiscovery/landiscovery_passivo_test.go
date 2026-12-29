package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugincontract"
)

// connAscolto e' un socket di ascolto finto che fa fallire il test se il
// plugin prova a scriverci.
type connAscolto struct {
	net.PacketConn
	t *testing.T
}

func (c connAscolto) WriteTo([]byte, net.Addr) (int, error) {
	c.t.Error("l'ascolto passivo non deve mai rispondere")
	return 0, errors.New("vietato")
}

func TestAscoltoPassivo(t *testing.T) {
	porte := map[string]int{}
	var mu sync.Mutex
	vecchia, vecchiLocali := apriAscolto, indirizziLocali
	t.Cleanup(func() { apriAscolto, indirizziLocali = vecchia, vecchiLocali })
	indirizziLocali = func() map[netip.Addr]bool { return map[netip.Addr]bool{} }
	apriAscolto = func(proto string, _ *net.Interface) (net.PacketConn, error) {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, err
		}
		mu.Lock()
		porte[proto] = c.LocalAddr().(*net.UDPAddr).Port
		mu.Unlock()
		return connAscolto{c, t}, nil
	}
	o, err := leggiConfig(json.RawMessage(`{"passive":true,"passive_seconds":5}`))
	if err != nil {
		t.Fatal(err)
	}
	o.durata = 600 * time.Millisecond
	scope := map[netip.Addr]string{netip.MustParseAddr("127.0.0.1"): "127.0.0.1"}
	inScope := func(ip netip.Addr) (string, bool) { a, ok := scope[ip]; return a, ok }

	go func() {
		time.Sleep(150 * time.Millisecond)
		manda := func(proto string, b []byte) {
			mu.Lock()
			porta := porte[proto]
			mu.Unlock()
			c, err := net.Dial("udp4", fmt.Sprintf("127.0.0.1:%d", porta))
			if err == nil {
				c.Write(b)
				c.Close()
			}
		}
		q := new(dns.Msg)
		q.SetQuestion("fileserv.", dns.TypeA)
		b, _ := q.Pack()
		manda("llmnr", b)
		// Una risposta LLMNR non conta: chi risponde non e' chi chiede.
		r := new(dns.Msg)
		r.SetReply(q)
		b2, _ := r.Pack()
		manda("llmnr", b2)
		nb := append([]byte{0x12, 0x34, 0x01, 0x10, 0, 1, 0, 0, 0, 0, 0, 0}, codificaNetBIOS("FILESERV", ' ', 0x20)...)
		manda("nbns", append(nb, 0x00, 0x20, 0x00, 0x01))
	}()
	p := Ascolta(context.Background(), o, inScope)
	if inc, motivo := p.incompleto(); inc {
		t.Fatalf("ascolto incompleto: %s", motivo)
	}
	e := p.Emittenti[netip.MustParseAddr("127.0.0.1")]
	if e == nil || e.Conteggi["llmnr"] != 1 || e.Conteggi["nbns"] != 1 {
		t.Fatalf("emittente: %+v", e)
	}
	if e.Nomi["llmnr"][0] != "fileserv" || e.Nomi["nbns"][0] != "fileserv<20>" {
		t.Errorf("nomi: %v", e.Nomi)
	}

	sc := &Scoperta{bersagli: []bersaglio{{netip.MustParseAddr("127.0.0.1"), "127.0.0.1"}}, indice: map[netip.Addr]*Dispositivo{}}
	sc.prepara()
	sc.Passivo = p
	fs := Valuta(sc)
	trovati := map[string]plugincontract.Finding{}
	for _, f := range fs {
		trovati[f.Key] = f
	}
	if f, ok := trovati["llmnr/query-emitted"]; !ok || f.Severity != plugincontract.SeverityMedium || f.Port != portaLLMNR {
		t.Errorf("llmnr/query-emitted: %+v", f)
	}
	if _, ok := trovati["nbns/query-emitted"]; !ok {
		t.Error("nbns/query-emitted mancante")
	}
	if _, ok := trovati["mdns/query-emitted"]; ok {
		t.Error("nessuna query mDNS e' stata mandata")
	}
	if ok, motivo := sc.Completo(opzioni{passivo: true}); !ok {
		t.Errorf("Completo: %s", motivo)
	}
}

func TestAscoltoSenzaCapability(t *testing.T) {
	vecchia := apriAscolto
	t.Cleanup(func() { apriAscolto = vecchia })
	apriAscolto = func(proto string, _ *net.Interface) (net.PacketConn, error) {
		if proto == "nbns" {
			return nil, &net.OpError{Op: "listen", Net: "udp4", Err: syscall.EACCES}
		}
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	}
	o, _ := leggiConfig(json.RawMessage(`{"passive":true}`))
	o.durata = 100 * time.Millisecond
	p := Ascolta(context.Background(), o, func(netip.Addr) (string, bool) { return "", false })
	inc, motivo := p.incompleto()
	if !inc || !strings.Contains(motivo, "CAP_NET_BIND_SERVICE") {
		t.Fatalf("senza capability l'ascolto NBT-NS deve dirlo e bloccare i findings: %v %q", inc, motivo)
	}
	sc := &Scoperta{indice: map[netip.Addr]*Dispositivo{netip.MustParseAddr("10.0.0.1"): {}}, Passivo: p, Conteggi: map[string]*Conteggio{}}
	if ok, _ := sc.Completo(opzioni{passivo: true}); ok {
		t.Error("con un protocollo passivo senza esito l'uscita findings non va emessa")
	}
}
