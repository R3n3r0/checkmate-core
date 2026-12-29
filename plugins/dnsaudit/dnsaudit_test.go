package main

import (
	"context"
	"crypto"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugincontract"
)

// --- scenario finto ---

const (
	zonaTest     = "example.com."
	resolverTest = "192.0.2.1:53"
	ns1          = "198.51.100.1:53"
	ns2          = "203.0.113.2:53"
)

// scenario descrive il DNS visto dal plugin: il resolver e i nameserver
// autoritativi, ognuno con i suoi difetti.
type scenario struct {
	ns          map[string][]string // nome NS -> indirizzi
	lame        map[string]bool     // server che risponde senza AA
	giu         map[string]bool     // server che non risponde
	aperto      map[string]bool     // server con ricorsione aperta
	axfr        map[string]esitoAXFR
	jolly       bool
	erroreNS    error // errore del resolver sulla query NS
	ds          []dns.RR
	dnskey      []dns.RR // DNSKEY e relative RRSIG
	soa         []dns.RR // SOA e relative RRSIG
	interrogati []string
	// intercettato: la rete risponde anche a sondaIntercettazione.
	intercettato bool
}

func nuovoScenario() *scenario {
	soa := &dns.SOA{Hdr: hdr(zonaTest, dns.TypeSOA), Ns: "ns1.example.net.", Mbox: "hostmaster.example.com.", Serial: 1}
	return &scenario{
		ns: map[string][]string{
			"ns1.example.net.": {"198.51.100.1"},
			"ns2.example.org.": {"203.0.113.2"},
		},
		lame: map[string]bool{}, giu: map[string]bool{}, aperto: map[string]bool{}, axfr: map[string]esitoAXFR{},
		soa: []dns.RR{soa},
	}
}

func hdr(nome string, tipo uint16) dns.RR_Header {
	return dns.RR_Header{Name: nome, Rrtype: tipo, Class: dns.ClassINET, Ttl: 3600}
}

func (s *scenario) Interroga(_ context.Context, q *dns.Msg, server string) (*dns.Msg, error) {
	s.interrogati = append(s.interrogati, server)
	if server == sondaIntercettazione && !s.intercettato {
		return nil, errors.New("i/o timeout")
	}
	r := new(dns.Msg)
	r.SetReply(q)
	if server == sondaIntercettazione {
		r.Rcode = dns.RcodeServerFailure
		return r, nil
	}
	domanda := q.Question[0]
	nome := strings.ToLower(domanda.Name)
	if server == resolverTest {
		r.RecursionAvailable = true
		switch {
		case domanda.Qtype == dns.TypeNS && nome == zonaTest:
			if s.erroreNS != nil {
				return nil, s.erroreNS
			}
			for n := range s.ns {
				r.Answer = append(r.Answer, &dns.NS{Hdr: hdr(zonaTest, dns.TypeNS), Ns: n})
			}
		case domanda.Qtype == dns.TypeDS && nome == zonaTest:
			r.Answer = s.ds
		case domanda.Qtype == dns.TypeA:
			for _, ip := range s.ns[nome] {
				if strings.Contains(ip, ".") {
					r.Answer = append(r.Answer, &dns.A{Hdr: hdr(nome, dns.TypeA), A: net.ParseIP(ip)})
				}
			}
		case domanda.Qtype == dns.TypeAAAA:
			for _, ip := range s.ns[nome] {
				if strings.Contains(ip, ":") {
					r.Answer = append(r.Answer, &dns.AAAA{Hdr: hdr(nome, dns.TypeAAAA), AAAA: net.ParseIP(ip)})
				}
			}
		}
		return r, nil
	}

	if s.giu[server] {
		return nil, errors.New("i/o timeout")
	}
	if q.RecursionDesired && nome != zonaTest {
		// Sonda della ricorsione.
		if !s.aperto[server] {
			r.Rcode = dns.RcodeRefused
			return r, nil
		}
		r.RecursionAvailable = true
		r.Answer = []dns.RR{&dns.A{Hdr: hdr(nome, dns.TypeA), A: net.ParseIP("192.0.2.80")}}
		return r, nil
	}
	r.Authoritative = !s.lame[server]
	switch {
	case nome == zonaTest && domanda.Qtype == dns.TypeSOA:
		if s.lame[server] {
			r.Rcode = dns.RcodeRefused
			return r, nil
		}
		r.Answer = s.soa
	case nome == zonaTest && domanda.Qtype == dns.TypeDNSKEY:
		r.Answer = s.dnskey
	case strings.HasSuffix(nome, "."+zonaTest):
		if s.jolly {
			r.Answer = []dns.RR{&dns.A{Hdr: hdr(nome, dns.TypeA), A: net.ParseIP("192.0.2.10")}}
		} else {
			r.Rcode = dns.RcodeNameError
		}
	}
	return r, nil
}

func (s *scenario) Trasferisci(_ context.Context, _ string, server string, _ int) (esitoAXFR, error) {
	if es, ok := s.axfr[server]; ok {
		return es, nil
	}
	return esitoAXFR{Rcode: "REFUSED"}, nil
}

// firma rende la zona firmata: DNSKEY (KSK), RRSIG sul DNSKEY e sul SOA,
// DS presso il padre. inizio e fine sono la validita' delle firme.
func (s *scenario) firma(t *testing.T, inizio, fine time.Time) *dns.DNSKEY {
	t.Helper()
	k := &dns.DNSKEY{Hdr: hdr(zonaTest, dns.TypeDNSKEY), Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
	priv, err := k.Generate(256)
	if err != nil {
		t.Fatal(err)
	}
	firma := func(rrset []dns.RR) *dns.RRSIG {
		sig := &dns.RRSIG{
			Hdr: hdr(zonaTest, dns.TypeRRSIG), Algorithm: k.Algorithm, KeyTag: k.KeyTag(), SignerName: zonaTest,
			Inception: uint32(inizio.Unix()), Expiration: uint32(fine.Unix()),
		}
		if err := sig.Sign(priv.(crypto.Signer), rrset); err != nil {
			t.Fatal(err)
		}
		return sig
	}
	soa := s.soa[0]
	s.dnskey = []dns.RR{k, firma([]dns.RR{k})}
	s.soa = []dns.RR{soa, firma([]dns.RR{soa})}
	s.ds = []dns.RR{k.ToDS(dns.SHA256)}
	return k
}

var oraTest = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func esegui(t *testing.T, s *scenario, mod func(*opzioni)) (map[string]any, *raccolta) {
	t.Helper()
	opz, err := validaConfig(config{Resolver: resolverTest})
	if err != nil {
		t.Fatal(err)
	}
	opz.sonda = sondaRiserva // example.com e' il dominio dei test
	if mod != nil {
		mod(&opz)
	}
	return Verifica(context.Background(), &audit{dominio: "example.com", opz: opz, res: s, ns: s, ora: oraTest})
}

func perChiave(fs []plugincontract.Finding) map[string]plugincontract.Finding {
	out := map[string]plugincontract.Finding{}
	for _, f := range fs {
		out[f.Key] = f
	}
	return out
}
