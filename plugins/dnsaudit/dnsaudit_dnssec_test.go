package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugincontract"
)

func TestDNSSEC(t *testing.T) {
	giorno := 24 * time.Hour
	casi := []struct {
		nome   string
		prep   func(*testing.T, *scenario)
		chiave string
		sev    plugincontract.Severity
	}{
		{"non attivo", func(*testing.T, *scenario) {}, "dnssec", plugincontract.SeverityLow},
		{"DS senza DNSKEY", func(t *testing.T, s *scenario) {
			s.firma(t, oraTest.Add(-giorno), oraTest.Add(10*giorno))
			s.dnskey = nil
		}, "dnssec-ds", plugincontract.SeverityHigh},
		{"DNSKEY senza DS", func(t *testing.T, s *scenario) {
			s.firma(t, oraTest.Add(-giorno), oraTest.Add(10*giorno))
			s.ds = nil
		}, "dnssec-ds", plugincontract.SeverityLow},
		{"DS che non corrisponde", func(t *testing.T, s *scenario) {
			s.firma(t, oraTest.Add(-giorno), oraTest.Add(10*giorno))
			s.ds[0].(*dns.DS).Digest = strings.Repeat("ab", 32)
		}, "dnssec-ds", plugincontract.SeverityHigh},
		{"firme scadute", func(t *testing.T, s *scenario) {
			s.firma(t, oraTest.Add(-20*giorno), oraTest.Add(-giorno))
		}, "dnssec-signature", plugincontract.SeverityHigh},
		{"firme in scadenza", func(t *testing.T, s *scenario) {
			s.firma(t, oraTest.Add(-giorno), oraTest.Add(6*time.Hour))
		}, "dnssec-signature", plugincontract.SeverityMedium},
		{"firma alterata", func(t *testing.T, s *scenario) {
			s.firma(t, oraTest.Add(-giorno), oraTest.Add(10*giorno))
			s.soa[0].(*dns.SOA).Serial = 2 // il SOA non e' piu' quello firmato
		}, "dnssec-signature", plugincontract.SeverityHigh},
		{"firma SOA mancante", func(t *testing.T, s *scenario) {
			s.firma(t, oraTest.Add(-giorno), oraTest.Add(10*giorno))
			s.soa = s.soa[:1]
		}, "dnssec-signature", plugincontract.SeverityHigh},
	}
	for _, c := range casi {
		t.Run(c.nome, func(t *testing.T) {
			s := nuovoScenario()
			c.prep(t, s)
			_, racc := esegui(t, s, func(o *opzioni) { o.controlli = map[string]bool{"dnssec": true} })
			if racc.incompleto {
				t.Fatalf("incompleto: %v", racc.errori)
			}
			f, ok := perChiave(racc.findings)[c.chiave]
			if !ok || f.Severity != c.sev {
				t.Fatalf("atteso %s %s, trovato %+v", c.chiave, c.sev, racc.findings)
			}
			if len(racc.findings) != 1 {
				t.Fatalf("un solo finding atteso: %+v", racc.findings)
			}
		})
	}
}

func TestTempoRRSIG(t *testing.T) {
	// Dopo il 2106 i 32 bit ricominciano: l'aritmetica seriale riporta il
	// valore vicino all'ora attuale.
	ora := time.Unix(1<<32+1000, 0)
	if got := tempoRRSIG(2000, ora); got.Unix() != 1<<32+2000 {
		t.Fatalf("tempoRRSIG: %v", got.Unix())
	}
	if got := tempoRRSIG(uint32(oraTest.Unix()), oraTest); !got.Equal(oraTest) {
		t.Fatalf("tempoRRSIG: %v", got)
	}
}

func TestQuadroIncompleto(t *testing.T) {
	t.Run("errore del resolver", func(t *testing.T) {
		s := nuovoScenario()
		s.erroreNS = errors.New("i/o timeout")
		res, racc := esegui(t, s, nil)
		if !racc.incompleto || res["complete"] != false || len(racc.findings) != 0 {
			t.Fatalf("atteso incompleto: %v", res)
		}
	})
	t.Run("nessun nameserver raggiungibile", func(t *testing.T) {
		s := nuovoScenario()
		s.giu[ns1], s.giu[ns2] = true, true
		_, racc := esegui(t, s, nil)
		if !racc.incompleto {
			t.Fatal("con tutti i nameserver giu' il quadro e' incompleto")
		}
	})
	t.Run("contesto scaduto", func(t *testing.T) {
		s := nuovoScenario()
		opz, _ := validaConfig(config{Resolver: resolverTest})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, racc := Verifica(ctx, &audit{dominio: "example.com", opz: opz, res: s, ns: s, ora: oraTest})
		if !racc.incompleto {
			t.Fatal("un contesto scaduto rende incompleto il quadro")
		}
	})
}
