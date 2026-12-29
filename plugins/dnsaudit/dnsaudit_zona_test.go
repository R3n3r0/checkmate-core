package main

import (
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

func TestZonaSanaSenzaFinding(t *testing.T) {
	s := nuovoScenario()
	s.firma(t, oraTest.Add(-24*time.Hour), oraTest.Add(14*24*time.Hour))
	res, racc := esegui(t, s, nil)
	if racc.incompleto {
		t.Fatalf("incompleto: %v", racc.errori)
	}
	if len(racc.findings) != 0 {
		t.Fatalf("finding inattesi: %+v", racc.findings)
	}
	if res["complete"] != true || res["wildcard"] != false {
		t.Fatalf("result: %v", res)
	}
	if d := res["dnssec"].(map[string]any); d["enabled"] != true || d["signature_expires"] == nil {
		t.Fatalf("dnssec: %v", d)
	}
}

func TestAXFRConcesso(t *testing.T) {
	s := nuovoScenario()
	s.axfr[ns1] = esitoAXFR{Ammesso: true, Record: 1234, Campioni: []string{"www.example.com", "vpn.example.com"}}
	_, racc := esegui(t, s, nil)
	f, ok := perChiave(racc.findings)["axfr/ns1.example.net"]
	if !ok {
		t.Fatalf("manca axfr/ns1: %+v", racc.findings)
	}
	if f.Severity != plugincontract.SeverityHigh || f.Kind != kindDNSAudit || f.Asset != "example.com" {
		t.Fatalf("finding: %+v", f)
	}
	if f.Evidence["records"] != 1234 || len(f.Evidence["sample_names"].([]string)) != 2 {
		t.Fatalf("evidenza: %v", f.Evidence)
	}
	if _, ok := perChiave(racc.findings)["axfr/ns2.example.org"]; ok {
		t.Fatal("ns2 rifiuta, non deve avere il finding")
	}
}

func TestRicorsioneAperta(t *testing.T) {
	s := nuovoScenario()
	s.aperto[ns2] = true
	_, racc := esegui(t, s, nil)
	fs := perChiave(racc.findings)
	if f, ok := fs["open-resolver/ns2.example.org"]; !ok || f.Severity != plugincontract.SeverityMedium {
		t.Fatalf("manca open-resolver/ns2: %+v", racc.findings)
	}
	if _, ok := fs["open-resolver/ns1.example.net"]; ok {
		t.Fatal("ns1 non e' aperto")
	}
}

func TestWildcard(t *testing.T) {
	s := nuovoScenario()
	s.jolly = true
	res, racc := esegui(t, s, nil)
	if _, ok := perChiave(racc.findings)["wildcard"]; !ok || res["wildcard"] != true {
		t.Fatalf("wildcard non trovato: %+v", racc.findings)
	}
}

func TestDelega(t *testing.T) {
	t.Run("lame", func(t *testing.T) {
		s := nuovoScenario()
		s.lame[ns2] = true
		_, racc := esegui(t, s, nil)
		f, ok := perChiave(racc.findings)["lame/ns2.example.org"]
		if !ok || f.Evidence["status"] != "lame" || !strings.Contains(f.Evidence["reason"].(string), "REFUSED") {
			t.Fatalf("lame: %+v", racc.findings)
		}
		if racc.incompleto {
			t.Fatal("un nameserver lame non rende incompleto il quadro")
		}
	})
	t.Run("irraggiungibile e senza indirizzi", func(t *testing.T) {
		s := nuovoScenario()
		s.giu[ns2] = true
		s.ns["ns3.example.org."] = nil
		_, racc := esegui(t, s, nil)
		fs := perChiave(racc.findings)
		if fs["lame/ns2.example.org"].Evidence["status"] != "unreachable" || fs["lame/ns3.example.org"].Evidence["status"] != "unresolved" {
			t.Fatalf("finding: %+v", racc.findings)
		}
	})
	t.Run("un solo nameserver", func(t *testing.T) {
		s := nuovoScenario()
		delete(s.ns, "ns2.example.org.")
		_, racc := esegui(t, s, nil)
		fs := perChiave(racc.findings)
		if _, ok := fs["single-ns"]; !ok {
			t.Fatalf("manca single-ns: %+v", racc.findings)
		}
		if _, ok := fs["ns-same-network"]; ok {
			t.Fatal("con un solo NS vale gia' single-ns")
		}
	})
	t.Run("stessa rete", func(t *testing.T) {
		s := nuovoScenario()
		s.ns["ns2.example.org."] = []string{"198.51.100.200"}
		_, racc := esegui(t, s, nil)
		f, ok := perChiave(racc.findings)["ns-same-network"]
		if !ok || f.Evidence["networks"].([]string)[0] != "198.51.100.0/24" {
			t.Fatalf("ns-same-network: %+v", racc.findings)
		}
	})
}
