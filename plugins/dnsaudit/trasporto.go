package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugins/netguard"
)

// trasporto manda le query DNS. Ce ne sono due: uno per il resolver, uno per
// i nameserver autoritativi. Sono un'interfaccia perche' i test non dipendano
// dalla rete.
type trasporto interface {
	// Interroga manda q a server (ip:porta) in UDP e, se la risposta e'
	// troncata, la ripete in TCP.
	Interroga(ctx context.Context, q *dns.Msg, server string) (*dns.Msg, error)
	// Trasferisci tenta un AXFR della zona da server, in TCP. Conta i record
	// senza conservarli, fino a max.
	Trasferisci(ctx context.Context, zona, server string, max int) (esitoAXFR, error)
}

// esitoAXFR e' cio' che resta di un trasferimento: mai la zona, solo quanti
// record sono arrivati e qualche nome d'esempio.
type esitoAXFR struct {
	// Ammesso: il server ha mandato la zona (il primo record e' il SOA).
	Ammesso bool
	// Rcode del rifiuto, se il server ha risposto con un errore.
	Rcode    string
	Record   int
	Troncato bool
	Campioni []string
}

// trasportoRete usa github.com/miekg/dns. Con guardato tutte le connessioni
// passano da netguard; senza, si usa un dialer normale (solo per il resolver
// di sistema, che sceglie l'operatore e non chi scrive il workflow).
type trasportoRete struct {
	guardato bool
	timeout  time.Duration
}

func (t trasportoRete) dialer() *net.Dialer {
	if t.guardato {
		return netguard.Dialer(t.timeout).Net()
	}
	return &net.Dialer{Timeout: t.timeout}
}

func (t trasportoRete) Interroga(ctx context.Context, q *dns.Msg, server string) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	c := &dns.Client{Net: "udp", Dialer: t.dialer(), UDPSize: dimensioneEDNS}
	r, _, err := c.ExchangeContext(ctx, q, server)
	if err != nil {
		return nil, err
	}
	if !r.Truncated {
		return r, nil
	}
	c.Net = "tcp"
	r, _, err = c.ExchangeContext(ctx, q, server)
	return r, err
}

// Trasferisci non usa dns.Transfer: la sua goroutine resta bloccata se chi
// legge smette prima della fine, come si fa qui al raggiungimento di max.
func (t trasportoRete) Trasferisci(ctx context.Context, zona, server string, max int) (esitoAXFR, error) {
	var es esitoAXFR
	conn, err := t.dialer().DialContext(ctx, "tcp", server)
	if err != nil {
		return es, err
	}
	dc := &dns.Conn{Conn: conn}
	defer dc.Close()
	// La scadenza dell'intero trasferimento e' quella del contesto; senza,
	// un server lento potrebbe tenere aperta la connessione all'infinito.
	scadenza := time.Now().Add(4 * t.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(scadenza) {
		scadenza = dl
	}
	_ = conn.SetDeadline(scadenza)
	ferma := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer ferma()

	q := new(dns.Msg)
	q.SetAxfr(zona)
	if err := dc.WriteMsg(q); err != nil {
		return es, err
	}
	visti := map[string]bool{}
	soa := 0
	for primo := true; ; primo = false {
		r, err := dc.ReadMsg()
		if err != nil {
			if es.Ammesso {
				// Il server ha cominciato a mandare la zona: il trasferimento
				// e' ammesso anche se si interrompe a meta'.
				es.Troncato = true
				return es, nil
			}
			return es, err
		}
		if r.Id != q.Id {
			return es, errors.New("risposta AXFR non corrispondente alla query")
		}
		if r.Rcode != dns.RcodeSuccess {
			es.Rcode = dns.RcodeToString[r.Rcode]
			return es, nil
		}
		if primo && (len(r.Answer) == 0 || r.Answer[0].Header().Rrtype != dns.TypeSOA) {
			// Alcuni server rispondono NOERROR senza record invece di REFUSED.
			return es, nil
		}
		for _, rr := range r.Answer {
			es.Ammesso = true
			if rr.Header().Rrtype == dns.TypeSOA {
				soa++
				if soa == 2 {
					// Il secondo SOA chiude il trasferimento (RFC 5936, 2.2).
					return es, nil
				}
				continue
			}
			es.Record++
			if nome := strings.ToLower(rr.Header().Name); len(es.Campioni) < maxCampioni && !visti[nome] {
				visti[nome] = true
				es.Campioni = append(es.Campioni, tronca(strings.TrimSuffix(nome, "."), 120))
			}
			if es.Record >= max {
				es.Troncato = true
				return es, nil
			}
		}
	}
}

// nameserverDiSistema legge il primo nameserver di resolv.conf, come
// dns-mail. Ritorna "" se il file non c'e'.
func nameserverDiSistema(percorso string) string {
	f, err := os.Open(percorso)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for sc.Scan() {
		campi := strings.Fields(sc.Text())
		if len(campi) < 2 || campi[0] != "nameserver" {
			continue
		}
		if ip, err := netip.ParseAddr(campi[1]); err == nil {
			return netip.AddrPortFrom(ip, 53).String()
		}
	}
	return ""
}

// ValidaResolver accetta "ip:porta" o "ip" (porta 53) e rifiuta cio' che
// netguard non lascerebbe raggiungere.
func ValidaResolver(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		ip, err2 := netip.ParseAddr(strings.Trim(s, "[]"))
		if err2 != nil {
			return "", fmt.Errorf("resolver non valido: %q — atteso ip:porta, es. 1.1.1.1:53", tronca(s, 60))
		}
		ap = netip.AddrPortFrom(ip, 53)
	}
	if ap.Port() == 0 {
		return "", fmt.Errorf("resolver non valido: porta 0")
	}
	if err := netguard.Verifica(ap.Addr()); err != nil {
		return "", fmt.Errorf("resolver non ammesso: %w", err)
	}
	return ap.String(), nil
}
