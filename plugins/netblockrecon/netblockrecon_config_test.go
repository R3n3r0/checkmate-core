package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestOrgSoloSuggerimenti(t *testing.T) {
	ripe := ripeAS64500()
	prepara(t, ripe, dnsFinto{}, nil)
	out := esegui(t, `{"seeds":["org:Example S.p.A."],"ptr":false}`)
	res := out.Data["result"].(map[string]any)
	sug := res["suggestions"].([]map[string]any)
	if len(sug) != 2 || sug[0]["asn"] != "AS64500" {
		t.Fatalf("suggerimenti = %v", sug)
	}
	if len(out.Data["prefixes"].([]map[string]any)) != 0 {
		t.Fatal("un seme org: non si espande")
	}
	for _, q := range ripe.richieste {
		if strings.HasPrefix(q, "announced-prefixes") {
			t.Fatal("nessun ASN suggerito va espanso")
		}
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("senza sonde nessun finding")
	}
}

func TestOltreMaxIPNessunFinding(t *testing.T) {
	prepara(t, ripeAS64500(), dnsFinto{}, nil)
	out := esegui(t, `{"seeds":["203.0.113.0/24"],"max_ips":100}`)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("oltre max_ips il controllo è incompleto")
	}
	if !strings.Contains(fmt.Sprint(out.Data["result"]), "max_ips") {
		t.Fatalf("motivo non riportato: %v", out.Data["result"])
	}
}

func TestOltreMaxTLSNessunFinding(t *testing.T) {
	amb := prepara(t, ripeAS64500(), dnsFinto{}, nil)
	out := esegui(t, `{"seeds":["203.0.113.0/29"],"tls_sans":true,"max_tls":4}`)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("oltre max_tls il controllo è incompleto")
	}
	if amb.handsake != 0 {
		t.Fatal("oltre max_tls non si apre nessun handshake")
	}
}

func TestSemiDalNodoAMonte(t *testing.T) {
	prepara(t, ripeAS64500(), dnsFinto{}, nil)
	out, err := netblockrecon{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"seed_path":"nets","ptr":false}`),
		Data:   map[string]any{"seeds": map[string]any{"nets": []any{"203.0.113.0/30", "boh", "AS64500"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	res := out.Data["result"].(map[string]any)
	if len(res["seeds"].([]map[string]any)) != 2 || !strings.Contains(fmt.Sprint(res["warnings"]), "1 valori") {
		t.Fatalf("semi letti: %v", res)
	}
}

func TestConfigRifiutata(t *testing.T) {
	casi := map[string]string{
		`{"seeds":["AS64500"],"foo":1}`:                      "unknown field",
		`{"seeds":["AS0"]}`:                                  "ASN non valido",
		`{"seeds":["10.0.0.0/4"]}`:                           "troppo grande",
		`{"seeds":["2001:db8::/8"]}`:                         "troppo grande",
		`{"seeds":["example.com"]}`:                          "non riconosciuto",
		`{"seeds":["org:ab"]}`:                               "org:",
		`{"seeds":["AS1"],"ptr_max_prefix":8}`:               "ptr_max_prefix",
		`{"seeds":["AS1"],"tls_port":8443}`:                  "tls_sans",
		`{"seeds":["AS1"],"ptr":false,"resolver":"1.1.1.1"}`: "resolver serve",
		`{"seeds":["AS1"],"resolver":"169.254.169.254"}`:     "resolver",
		`{"seeds":["AS1"],"cloud_providers":["akamai"]}`:     "akamai",
		`{"seeds":["AS1"],"max_ips":100000}`:                 "max_ips",
		`{"seeds":["AS1"],"concurrency":1000}`:               "concurrency",
		`{"seeds":["AS1"],"timeout_ms":9999999}`:             "timeout_ms",
	}
	for cfg, atteso := range casi {
		if _, _, err := leggiConfig(json.RawMessage(cfg)); err == nil || !strings.Contains(err.Error(), atteso) {
			t.Errorf("%s: errore %v, atteso %q", cfg, err, atteso)
		}
	}
	var troppi []string
	for i := 0; i <= maxSemi; i++ {
		troppi = append(troppi, fmt.Sprintf("AS%d", i+1))
	}
	b, _ := json.Marshal(map[string]any{"seeds": troppi})
	if _, _, err := leggiConfig(b); err == nil {
		t.Error("troppi semi accettati")
	}
}

func TestSemiCanonici(t *testing.T) {
	casi := map[string]string{
		"as64500":            "AS64500",
		"203.0.113.77/24":    "203.0.113.0/24",
		"::ffff:203.0.113.5": "203.0.113.5",
		"[2001:db8::1]":      "2001:db8::1",
		"ORG:  Example  ":    "org:Example",
	}
	for in, atteso := range casi {
		s, err := validaSeme(in)
		if err != nil || s.Testo != atteso {
			t.Errorf("%q: %q, %v (atteso %q)", in, s.Testo, err, atteso)
		}
	}
}

func TestEsempi(t *testing.T) {
	manifestcheck.Esempi(t, netblockrecon{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, _, err = leggiConfig(raw)
		return err
	})
}
