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

// interrogatore manda una query DNS a un server (ip:porta), in UDP e, se la
// risposta e' troncata, in TCP. ricorsiva imposta il bit RD. E'
// un'interfaccia perche' i test non dipendano dalla rete.
type interrogatore interface {
	Chiedi(ctx context.Context, server, nome string, tipo uint16, ricorsiva bool) (*dns.Msg, error)
}

// nuoviInterrogatori e' sostituibile nei test: ritorna l'interrogatore del
// resolver e quello dei nameserver autoritativi.
var nuoviInterrogatori = func(resolverEsplicito bool, timeout time.Duration) (interrogatore, interrogatore) {
	return dnsRete{guardato: resolverEsplicito, timeout: timeout}, dnsRete{guardato: true, timeout: timeout}
}

// dnsRete usa github.com/miekg/dns. Con guardato le connessioni passano da
// netguard; senza, si usa un dialer normale: solo per il resolver di
// sistema, che sceglie l'operatore e non chi scrive il workflow (come in
// dns-audit). I nameserver autoritativi li sceglie, di fatto, chi controlla
// i domini interrogati: passano sempre da netguard.
type dnsRete struct {
	guardato bool
	timeout  time.Duration
}

func (t dnsRete) dialer() *net.Dialer {
	if t.guardato {
		return netguard.Dialer(t.timeout).Net()
	}
	return &net.Dialer{Timeout: t.timeout}
}

func (t dnsRete) Chiedi(ctx context.Context, server, nome string, tipo uint16, ricorsiva bool) (*dns.Msg, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(nome), tipo)
	q.RecursionDesired = ricorsiva
	q.SetEdns0(dimensioneEDNS, false)
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	c := &dns.Client{Net: "udp", Dialer: t.dialer(), UDPSize: dimensioneEDNS}
	r, _, err := c.ExchangeContext(ctx, q, server)
	if err != nil {
		return nil, pulisciDNS(err)
	}
	if !r.Truncated {
		return r, nil
	}
	c.Net = "tcp"
	r, _, err = c.ExchangeContext(ctx, q, server)
	if err != nil {
		return nil, pulisciDNS(err)
	}
	return r, nil
}

// errTimeoutDNS distingue un server che non risponde da uno che risponde male.
var errTimeoutDNS = errors.New("il server DNS non ha risposto in tempo")

// pulisciDNS riduce gli errori di rete a un messaggio breve.
func pulisciDNS(err error) error {
	if errors.Is(err, netguard.ErrBloccato) {
		s := err.Error()
		if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
			s = s[i:]
		}
		return errors.New(s)
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return errTimeoutDNS
	}
	return fmt.Errorf("query DNS fallita: %s", tronca(err.Error(), 200))
}

// nameserverDiSistema legge il primo nameserver di resolv.conf. Ritorna ""
// se il file non c'e'.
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

// ValidaResolver accetta "ip:porta" o "ip" (porta 53) e rifiuta cio' che
// netguard non lascerebbe raggiungere. Niente nomi: risolvere il resolver
// richiederebbe un altro resolver.
func ValidaResolver(s string) (string, error) {
	s = strings.TrimSpace(s)
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		ip, err2 := netip.ParseAddr(strings.Trim(s, "[]"))
		if err2 != nil || ip.Zone() != "" {
			return "", fmt.Errorf("resolver non valido: %q — atteso un IP con porta facoltativa, es. 1.1.1.1 o 9.9.9.9:53", tronca(s, 60))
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

// nomeDi porta un nome DNS in minuscolo senza punto finale.
func nomeDi(n string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
}

// recordNS ritorna i target NS di sezione con proprietario nome.
func recordNS(sezione []dns.RR, nome string) []string {
	var out []string
	visti := map[string]bool{}
	for _, rr := range sezione {
		ns, ok := rr.(*dns.NS)
		if !ok || nomeDi(ns.Hdr.Name) != nome {
			continue
		}
		t := nomeDi(ns.Ns)
		if t != "" && !visti[t] && len(out) < maxNSPerZona {
			visti[t] = true
			out = append(out, t)
		}
	}
	return out
}

// haCNAME dice se la risposta contiene un CNAME per nome.
func haCNAME(m *dns.Msg, nome string) bool {
	for _, rr := range m.Answer {
		if c, ok := rr.(*dns.CNAME); ok && nomeDi(c.Hdr.Name) == nome {
			return true
		}
	}
	return false
}

// indirizziDi ritorna gli A/AAAA della risposta: con soloNome, solo quelli
// con proprietario nome (record diretti, non in fondo a una catena CNAME).
func indirizziDi(m *dns.Msg, nome string, soloNome bool) []netip.Addr {
	var out []netip.Addr
	for _, rr := range m.Answer {
		if soloNome && nomeDi(rr.Header().Name) != nome {
			continue
		}
		var ip net.IP
		switch x := rr.(type) {
		case *dns.A:
			ip = x.A
		case *dns.AAAA:
			ip = x.AAAA
		default:
			continue
		}
		if a, ok := netip.AddrFromSlice(ip); ok && len(out) < maxIndirizzi {
			out = append(out, a.Unmap())
		}
	}
	return out
}
