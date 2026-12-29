package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestExecute(t *testing.T) {
	s := nuovoScenario()
	s.axfr[ns2] = esitoAXFR{Ammesso: true, Record: 3}
	vecchio := nuoviTrasporti
	defer func() { nuoviTrasporti = vecchio }()
	var esplicito bool
	nuoviTrasporti = func(e bool, _ time.Duration) (trasporto, trasporto) { esplicito = e; return s, s }

	cfg, _ := json.Marshal(config{DominioPath: "zona", Resolver: resolverTest, Controlli: []string{"axfr"}})
	out, err := dnsaudit{}.Execute(context.Background(), plugincontract.Input{
		Config: cfg, Data: map[string]any{"domain": map[string]any{"zona": "https://Example.COM/x"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !esplicito {
		t.Fatal("con un resolver in config il trasporto del resolver passa da netguard")
	}
	fs, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok || len(fs) != 1 {
		t.Fatalf("findings: %v", out.Data[plugincontract.FindingsPort])
	}
	if f := fs[0].(map[string]any); f["key"] != "axfr/ns2.example.org" {
		t.Fatalf("finding: %v", f)
	}
	// Solo AXFR: niente query di wildcard o DNSSEC.
	for _, srv := range s.interrogati {
		if srv != resolverTest && srv != ns1 && srv != ns2 && srv != sondaIntercettazione {
			t.Fatalf("server inatteso: %s", srv)
		}
	}

	s.erroreNS = errors.New("SERVFAIL")
	out, err = dnsaudit{}.Execute(context.Background(), plugincontract.Input{Config: cfg, Data: map[string]any{"domain": map[string]any{"zona": "example.com"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con il quadro incompleto findings non deve essere emesso")
	}
}

func TestValidaConfig(t *testing.T) {
	cattive := []config{
		{TimeoutMs: -1}, {TimeoutMs: maxTimeoutMs + 1},
		{TimeoutQueryMs: maxTimeoutQueryMs + 1},
		{MaxNameserver: 17}, {MaxRecordAXFR: maxAXFRLimite + 1},
		{OreAvvisoRRSIG: maxOreAvviso + 1},
		{Controlli: []string{"exploit"}},
		{Controlli: []string{"axfr", "axfr", "axfr", "axfr", "axfr", "axfr"}},
		{NomeSonda: "non valido"},
		{Resolver: "169.254.169.254:53"},
		{Resolver: "resolver.example.com"},
	}
	for _, c := range cattive {
		if _, err := validaConfig(c); err == nil {
			t.Errorf("config %+v accettata", c)
		}
	}
	opz, err := validaConfig(config{})
	if err != nil || len(opz.controlli) != len(controlli) || opz.maxNS != maxNSDefault {
		t.Fatalf("default: %+v %v", opz, err)
	}
}

func TestSonda(t *testing.T) {
	if sondaEstranea("example.com", "example.com") == nil || sondaEstranea("www.example.com", "example.com") == nil {
		t.Fatal("sonda dentro il dominio accettata")
	}
	if sondaEstranea("example.net", "example.com") != nil {
		t.Fatal("sonda estranea rifiutata")
	}
	// Con il dominio example.com la sonda di default ripiega su example.net.
	s := nuovoScenario()
	vecchio := nuoviTrasporti
	defer func() { nuoviTrasporti = vecchio }()
	nuoviTrasporti = func(bool, time.Duration) (trasporto, trasporto) { return s, s }
	cfg, _ := json.Marshal(config{Dominio: "example.com", Resolver: resolverTest})
	if _, err := (dnsaudit{}).Execute(context.Background(), plugincontract.Input{Config: cfg}); err != nil {
		t.Fatal(err)
	}
	cfg, _ = json.Marshal(config{Dominio: "example.com", Resolver: resolverTest, NomeSonda: "a.example.com"})
	if _, err := (dnsaudit{}).Execute(context.Background(), plugincontract.Input{Config: cfg}); err == nil {
		t.Fatal("sonda scelta dentro il dominio accettata")
	}
}

func TestNormalizzaDominio(t *testing.T) {
	casi := map[string]string{
		"Example.COM.":             "example.com",
		"https://user:pw@a.b.it/x": "a.b.it",
		"info@esempio.it":          "esempio.it",
	}
	for in, atteso := range casi {
		if got, err := NormalizzaDominio(in); err != nil || got != atteso {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"localhost", "192.0.2.1", "a..b", ""} {
		if _, err := NormalizzaDominio(bad); err == nil {
			t.Errorf("%q accettato", bad)
		}
	}
}

func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, dnsaudit{}.Manifest(), func(c config) error {
		_, err := validaConfig(c)
		return err
	})
}

// Una rete che intercetta la porta 53 risponde anche a un indirizzo che non
// esiste: i nameserver sembrerebbero lame, quindi niente controlli e niente
// findings.
func TestReteCheIntercettaIlDNS(t *testing.T) {
	s := nuovoScenario()
	s.intercettato = true
	res, racc := esegui(t, s, nil)
	if !racc.incompleto || res["dns_intercepted"] != true || res["complete"] != false {
		t.Fatalf("risultato: %v", res)
	}
	if len(racc.findings) != 0 {
		t.Fatalf("findings con la rete intercettata: %v", racc.findings)
	}
	for _, srv := range s.interrogati {
		if srv != sondaIntercettazione {
			t.Fatalf("dopo la sonda nessun'altra query, invece %s", srv)
		}
	}
	if e := strings.Join(racc.errori, " "); !strings.Contains(e, "intercetta il DNS") {
		t.Fatalf("errori: %v", racc.errori)
	}
}
