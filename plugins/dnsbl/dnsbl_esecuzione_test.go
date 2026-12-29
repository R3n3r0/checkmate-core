package main

import (
	"errors"
	"net"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestDNSBLAssetEFindings(t *testing.T) {
	f := &finto{tabella: map[string][]string{
		"1.2.0.192.zen.spamhaus.org":   {"127.0.0.4"},
		"1.2.0.192.bl.spamcop.net":     {"127.0.0.2"},
		"bad.example.dbl.spamhaus.org": {"127.0.1.6"},
	}}
	usa(t, f)
	monte := []plugincontract.Finding{{Asset: "192.0.2.1", Kind: "open-port", Key: "tcp/25", Severity: "info", Title: "25 aperta"}}
	out := esegui(t, nil, map[string]any{
		"assets":   []any{"bad.example", "10.0.0.1", "2001:db8::1"},
		"findings": plugincontract.FindingsData(monte),
	})
	fs := decodifica(t, out.Data["findings"])
	per := map[string]plugincontract.Finding{}
	for _, x := range fs {
		per[x.Asset+"|"+x.Key] = x
	}
	if _, ok := per["192.0.2.1|tcp/25"]; !ok {
		t.Fatal("il finding in ingresso va passato")
	}
	if x := per["192.0.2.1|dnsbl/zen.spamhaus.org"]; x.Kind != "reputation" || x.Severity != "high" {
		t.Fatalf("zen: %+v", x)
	}
	if x := per["192.0.2.1|dnsbl/bl.spamcop.net"]; x.Severity != "medium" {
		t.Fatalf("spamcop: %+v", x)
	}
	if x := per["bad.example|dnsbl/dbl.spamhaus.org"]; x.Severity != "high" {
		t.Fatalf("dbl: %+v", x)
	}
	if len(fs) != 4 {
		t.Fatalf("attesi 4 finding, %d: %+v", len(fs), fs)
	}
	if len(decodifica(t, out.Data["matched"])) != 3 {
		t.Fatal("matched: i tre reputation")
	}
	// 10.0.0.1 non pubblico: nessuna query; 2001:db8::1 in nibble.
	for _, q := range f.query {
		if q == "1.0.0.10.zen.spamhaus.org" {
			t.Fatal("un indirizzo privato non va mandato alle DNSBL")
		}
	}
	trovato := false
	for _, q := range f.query {
		if q == "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.bl.spamcop.net" {
			trovato = true
		}
	}
	if !trovato {
		t.Fatalf("query IPv6 mancante: %v", f.query)
	}
}

func TestDNSBLRifiutoNonEmetteFindings(t *testing.T) {
	usa(t, &finto{tabella: map[string][]string{"1.2.0.192.zen.spamhaus.org": {"127.255.255.254"}}})
	monte := []plugincontract.Finding{{Asset: "192.0.2.1", Kind: "open-port", Key: "tcp/25", Title: "x"}}
	out := esegui(t, nil, map[string]any{"findings": plugincontract.FindingsData(monte)})
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("una lista che rifiuta: il controllo e' incompleto, niente findings")
	}
	if len(decodifica(t, out.Data["unchecked"])) != 1 {
		t.Fatal("unchecked atteso")
	}
	righe := out.Data["result"].([]map[string]any)
	rifiutato := false
	for _, r := range righe {
		if r["list"] == "zen.spamhaus.org" && r["status"] == "refused" {
			rifiutato = true
		}
		if r["status"] == "listed" {
			t.Fatal("127.255.255.254 non vale come elencato")
		}
	}
	if !rifiutato {
		t.Fatal("riga refused attesa")
	}
}

func TestDNSBLErroreDNS(t *testing.T) {
	usa(t, &finto{errori: map[string]error{"1.2.0.192.bl.spamcop.net": &net.DNSError{Err: "server misbehaving", IsTemporary: true}}})
	out := esegui(t, nil, map[string]any{"assets": "192.0.2.1"})
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("errore DNS: niente findings")
	}
	// Tutto pulito: lista vuota (ha guardato).
	usa(t, &finto{})
	out = esegui(t, nil, map[string]any{"assets": "192.0.2.1"})
	if fs, ok := out.Data["findings"].([]any); !ok || len(fs) != 0 {
		t.Fatalf("attesa lista vuota: %#v", out.Data["findings"])
	}
}

func TestDNSBLRisolviNomi(t *testing.T) {
	f := &finto{tabella: map[string][]string{
		"mail.example.com":           {"192.0.2.9", "192.0.2.8"},
		"9.2.0.192.zen.spamhaus.org": {"127.0.0.3"},
		"8.2.0.192.zen.spamhaus.org": {"127.0.0.2"},
	}}
	usa(t, f)
	out := esegui(t, map[string]any{"resolve_hostnames": true, "ip_lists": []string{"zen.spamhaus.org"}, "domain_lists": []string{}}, map[string]any{"assets": "mail.example.com"})
	fs := decodifica(t, out.Data["findings"])
	if len(fs) != 1 || fs[0].Asset != "mail.example.com" || fs[0].Severity != "high" {
		t.Fatalf("%+v", fs)
	}
	ips, _ := fs[0].Evidence["ips"].([]any)
	if len(ips) != 2 {
		t.Fatalf("ips: %v", fs[0].Evidence)
	}
	// Risoluzione fallita: incompleto.
	usa(t, &finto{errori: map[string]error{"mail.example.com": errors.New("boom")}})
	out = esegui(t, map[string]any{"resolve_hostnames": true}, map[string]any{"assets": "mail.example.com"})
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("risoluzione fallita: niente findings")
	}
}
