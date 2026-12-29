package main

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestNSNonRegistratoELame(t *testing.T) {
	a := installa(t, nil)
	d := a.dns
	// Apice sano.
	d.r("example.com", "NS", 0, "example.com NS ns1.example.com.")
	d.r("ns1.example.com", "A", 0, "ns1.example.com A 198.51.100.1")
	d.imposta("198.51.100.1:53", "example.com", "SOA", 0, true, []string{"example.com SOA ns1.example.com. h.example.com. 1 2 3 4 5"}, nil)
	// shop: un NS con dominio libero, uno sano.
	d.r("shop.example.com", "NS", 0, "shop.example.com NS ns1.dead-dns.net.", "shop.example.com NS ns2.good.net.")
	d.r("dead-dns.net", "NS", dns.RcodeNameError)
	d.r("ns2.good.net", "A", 0, "ns2.good.net A 198.51.100.2")
	d.imposta("198.51.100.2:53", "shop.example.com", "SOA", 0, true, nil, nil)
	// www: non e' l'apice di una zona.
	out := esegui(t, map[string]any{"checks": []string{"ns"}}, map[string]any{"hosts": []any{"example.com", "shop.example.com", "www.example.com"}})
	fs := perChiave(t, out)
	f := fs["shop.example.com ns/ns1.dead-dns.net"]
	if len(fs) != 1 || f == nil || f["severity"] != "high" {
		t.Fatalf("finding = %v", fs)
	}
	ev := f["evidence"].(map[string]any)
	if ev["registration"] != regNonRegistrato || ev["confirmed_by"] != "rdap" || ev["registrable_domain"] != "dead-dns.net" {
		t.Errorf("evidence = %v", ev)
	}
	// I nameserver autoritativi si interrogano senza ricorsione.
	for _, q := range d.chiesti {
		if strings.HasPrefix(q, "198.51.100.") && strings.HasSuffix(q, "rd=true") {
			t.Errorf("query ricorsiva a un autoritativo: %s", q)
		}
	}
}

func TestDelegaOrfana(t *testing.T) {
	a := installa(t, nil)
	d := a.dns
	d.r("dev.example.com", "NS", dns.RcodeServerFailure)
	d.r("example.com", "NS", 0, "example.com NS ns1.example.com.")
	d.r("ns1.example.com", "A", 0, "ns1.example.com A 198.51.100.1")
	d.imposta("198.51.100.1:53", "dev.example.com", "NS", 0, false, nil,
		[]string{"dev.example.com NS ns-1.awsdns-01.com.", "dev.example.com NS ns-2.awsdns-02.net."})
	d.r("ns-1.awsdns-01.com", "A", 0, "ns-1.awsdns-01.com A 205.251.192.1")
	d.r("ns-2.awsdns-02.net", "A", 0, "ns-2.awsdns-02.net A 205.251.194.2")
	d.imposta("205.251.192.1:53", "dev.example.com", "SOA", dns.RcodeRefused, false, nil, nil)
	d.imposta("205.251.194.2:53", "dev.example.com", "SOA", dns.RcodeRefused, false, nil, nil)
	d.r("dev.example.com", "MX", dns.RcodeServerFailure)
	fs := perChiave(t, esegui(t, nil, map[string]any{"hosts": "dev.example.com"}))
	for _, k := range []string{"dev.example.com ns/ns-1.awsdns-01.com", "dev.example.com ns/ns-2.awsdns-02.net"} {
		f := fs[k]
		if f == nil || f["severity"] != "high" || f["evidence"].(map[string]any)["orphaned_delegation"] != true {
			t.Errorf("%s = %v", k, f)
		}
		if f != nil && f["evidence"].(map[string]any)["source"] != "referral:example.com" {
			t.Errorf("fonte = %v", f["evidence"])
		}
	}
	if len(fs) != 2 {
		t.Errorf("finding = %v", fs)
	}

	// Un solo nameserver rotto su due: low.
	d.imposta("205.251.194.2:53", "dev.example.com", "SOA", 0, true, nil, nil)
	fs = perChiave(t, esegui(t, nil, map[string]any{"hosts": "dev.example.com"}))
	if f := fs["dev.example.com ns/ns-1.awsdns-01.com"]; len(fs) != 1 || f == nil || f["severity"] != "low" {
		t.Fatalf("finding = %v", fs)
	}
}
