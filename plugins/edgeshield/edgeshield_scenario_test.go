package main

import (
	"net"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestScenarioCompleto(t *testing.T) {
	scenario(t)
	out := esegui(t, `{"hosts":["shop.example.com","https://api.example.com/x","plain.example.com","portal.example.com","gone.example.com","dead.example.com"],"origins":["198.51.100.21","198.51.100.22","104.16.0.9"]}`,
		map[string]any{"origins": []any{map[string]any{"public_ip": "198.51.100.20"}, "non un ip"}})
	fs := findingsDi(t, out)

	attesi := map[string]string{
		"shop.example.com origin-bypass/198.51.100.20": "high",
		"api.example.com mixed-edge/cloudflare":        "medium",
		"plain.example.com no-waf":                     "low",
	}
	for k, sev := range attesi {
		f, ok := fs[k]
		if !ok {
			t.Errorf("finding %s mancante", k)
			continue
		}
		if f["severity"] != sev {
			t.Errorf("%s: %v, attesa %s", k, f["severity"], sev)
		}
	}
	if len(fs) != len(attesi) {
		for k := range fs {
			if _, ok := attesi[k]; !ok {
				t.Errorf("finding inatteso %s", k)
			}
		}
	}
	ev := fs["shop.example.com origin-bypass/198.51.100.20"]["evidence"].(map[string]any)
	if ev["body_match"] != true {
		t.Errorf("evidenze del bypass: %v", ev)
	}

	// protected e unprotected.
	prot := out.Data["protected"].([]any)
	if len(prot) != 3 {
		t.Errorf("protected: %v", prot)
	}
	unp, ok := out.Data["unprotected"].([]any)
	if !ok || len(unp) != 1 || unp[0] != "plain.example.com" {
		t.Errorf("unprotected: %v", out.Data["unprotected"])
	}

	res := out.Data["result"].(map[string]any)
	stati := map[string]string{}
	var shop, portal *esitoNome
	for _, n := range res["hosts"].([]*esitoNome) {
		stati[n.Host] = n.Stato
		switch n.Host {
		case "shop.example.com":
			shop = n
		case "portal.example.com":
			portal = n
		}
	}
	if stati["gone.example.com"] != "nxdomain" || stati["dead.example.com"] != "unreachable" || stati["portal.example.com"] != "protected" {
		t.Errorf("stati: %v", stati)
	}
	if portal == nil || len(portal.Provider) != 1 || portal.Provider[0].Provider != "akamai" || len(portal.Provider[0].Da) != 2 {
		t.Errorf("akamai: %+v", portal.Provider)
	}
	esiti := map[string]string{}
	for _, o := range shop.Origini {
		esiti[o.IP] = o.Esito
	}
	if esiti["198.51.100.20"] != "bypass" || esiti["198.51.100.21"] != "different" || esiti["198.51.100.22"] != "unreachable" || esiti["104.16.0.9"] != "edge" {
		t.Errorf("origini: %v", esiti)
	}
}

func TestSoloUnprotectedSeVuota(t *testing.T) {
	scenario(t)
	out := esegui(t, `{"hosts":["shop.example.com"],"origin_check":false}`, nil)
	if _, ok := out.Data["unprotected"]; ok {
		t.Error("unprotected emessa vuota")
	}
	if len(findingsDi(t, out)) != 0 {
		t.Error("finding senza prove di origine")
	}
}

func TestErroreDNSNessunFinding(t *testing.T) {
	scenario(t)
	nuovoRisolutore = func() risolutore {
		return dnsFinto{ip: map[string][]string{"plain.example.com": {"192.0.2.10"}}, err: map[string]error{"x.example.com": &net.DNSError{Err: "i/o timeout", IsTimeout: true}}}
	}
	out := esegui(t, `{"hosts":["plain.example.com","x.example.com"]}`, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Error("findings emessi con un errore DNS")
	}
	if !strings.Contains(out.Data["result"].(map[string]any)["incomplete"].(string), "x.example.com") {
		t.Error("motivo assente")
	}
}

func TestTettoProve(t *testing.T) {
	scenario(t)
	out := esegui(t, `{"hosts":["shop.example.com"],"origins":["198.51.100.20","198.51.100.21"],"max_probes":1}`, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Error("findings emessi oltre max_probes")
	}
}

func TestNomiDaSubdomainEnum(t *testing.T) {
	scenario(t)
	out := esegui(t, `{"origin_check":false}`, map[string]any{"hosts": []any{
		map[string]any{"kind": "subdomain", "key": "plain.example.com", "asset": "example.com"},
		"192.0.2.1", "*.wild.example.com",
	}})
	res := out.Data["result"].(map[string]any)
	nomi := []string{}
	for _, n := range res["hosts"].([]*esitoNome) {
		nomi = append(nomi, n.Host)
	}
	if strings.Join(nomi, ",") != "plain.example.com,wild.example.com" {
		t.Errorf("nomi: %v", nomi)
	}
}
