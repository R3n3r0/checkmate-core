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

	"go-va-continous-scanner/plugins/enrich"
	"go-va-continous-scanner/plugins/netguard"
)

// verificaIP e' netguard.Verifica, sostituibile nei test.
var verificaIP = netguard.Verifica

const dimensioneEDNS = 4096

// interrogatore manda una query DNS ricorsiva. E' un'interfaccia perche' i
// test non dipendano dalla rete.
type interrogatore interface {
	Chiedi(ctx context.Context, server, nome string, tipo uint16) (*dns.Msg, error)
}

// nuovoInterrogatore e' sostituibile nei test. Con un resolver indicato in
// config le query passano da netguard; quello di sistema lo sceglie
// l'operatore e non chi scrive il workflow (come in dns-audit e
// dangling-dns).
var nuovoInterrogatore = func(guardato bool, timeout time.Duration) interrogatore {
	return dnsRete{guardato: guardato, timeout: timeout}
}

type dnsRete struct {
	guardato bool
	timeout  time.Duration
}

func (t dnsRete) Chiedi(ctx context.Context, server, nome string, tipo uint16) (*dns.Msg, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(nome), tipo)
	q.RecursionDesired = true
	q.SetEdns0(dimensioneEDNS, false)
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	d := &net.Dialer{Timeout: t.timeout}
	if t.guardato {
		d = netguard.Dialer(t.timeout).Net()
	}
	c := &dns.Client{Net: "udp", Dialer: d, UDPSize: dimensioneEDNS}
	r, _, err := c.ExchangeContext(ctx, q, server)
	if err == nil && r.Truncated {
		c.Net = "tcp"
		r, _, err = c.ExchangeContext(ctx, q, server)
	}
	if err != nil {
		if errors.Is(err, netguard.ErrBloccato) {
			return nil, errors.New("resolver bloccato da netguard")
		}
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
			return nil, errors.New("il resolver non ha risposto in tempo")
		}
		return nil, fmt.Errorf("query DNS fallita: %s", enrich.Tronca(err.Error(), 160))
	}
	return r, nil
}

// nameserverDiSistema legge il primo nameserver di resolv.conf; "" se manca.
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
			return netip.AddrPortFrom(ip.WithZone(""), 53).String()
		}
	}
	return ""
}
