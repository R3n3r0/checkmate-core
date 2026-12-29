package main

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestDaASNaIPInUso(t *testing.T) {
	ripe := ripeAS64500()
	amb := prepara(t, ripe, dnsFinto{
		ptr:      map[string][]string{"203.0.113.1": {"host1.example.com"}, "198.51.100.1": {"ec2-198-51-100-1.compute.amazonaws.com"}},
		servfail: map[string]bool{"203.0.113.2": true},
	}, map[string][]string{"203.0.113.3": {"www.example.com", "*.example.com"}})
	out := esegui(t, `{"seeds":["as64500"],"tls_sans":true,"resolver":"9.9.9.9"}`)

	fs := findings(t, out)
	chiavi := map[string]plugincontract.Finding{}
	for _, f := range fs {
		chiavi[f.Key] = f
		if f.Asset != "AS64500" || f.Kind != kindNetblock || f.Severity != plugincontract.SeverityInfo {
			t.Fatalf("finding inatteso: %+v", f)
		}
	}
	if len(fs) != 3 || chiavi["ip/203.0.113.1"].Key == "" || chiavi["ip/203.0.113.3"].Key == "" || chiavi["ip/198.51.100.1"].Key == "" {
		t.Fatalf("attesi 3 IP in uso, avuti %v", chiavi)
	}
	if c, _ := chiavi["ip/198.51.100.1"].Evidence["cloud"].(map[string]any); c["provider"] != "aws" {
		t.Fatalf("etichetta cloud mancante: %v", chiavi["ip/198.51.100.1"].Evidence)
	}
	nomi := out.Data["names"].([]string)
	if strings.Join(nomi, ",") != "ec2-198-51-100-1.compute.amazonaws.com,host1.example.com,www.example.com" {
		t.Fatalf("names = %v", nomi)
	}
	ips := out.Data["ips"].([]string)
	if strings.Join(ips, ",") != "198.51.100.1,203.0.113.1,203.0.113.3" {
		t.Fatalf("ips = %v", ips)
	}
	righe := out.Data["prefixes"].([]map[string]any)
	if len(righe) != 4 {
		t.Fatalf("attesi 4 prefissi (il valore non valido scartato): %v", righe)
	}
	per := map[string]map[string]any{}
	for _, r := range righe {
		per[r["prefix"].(string)] = r
	}
	if per["203.0.113.0/30"]["enumerated"] != true || per["203.0.113.0/30"]["in_use"] != 2 || per["203.0.113.0/30"]["org"] != "Example S.p.A." || per["203.0.113.0/30"]["country"] != "IT" {
		t.Fatalf("prefisso piccolo: %v", per["203.0.113.0/30"])
	}
	if per["10.20.0.0/16"]["enumerated"] != false || per["2001:db8::/32"]["enumerated"] != false {
		t.Fatalf("i prefissi grandi non si enumerano: %v", righe)
	}
	if per["198.51.100.0/31"]["cloud"] != "aws" || per["203.0.113.0/30"]["holder"] != "EXAMPLE-AS - Example S.p.A." {
		t.Fatalf("etichette: %v", righe)
	}
	// RDAP solo per i prefissi pubblici: 10.20.0.0/16 no, 2001:db8::/32 non
	// ha registro nel bootstrap finto.
	if amb.rdap != 2 {
		t.Fatalf("attese 2 richieste RDAP, avute %d", amb.rdap)
	}
	if amb.handsake != 6 {
		t.Fatalf("attesi 6 handshake (4+2 indirizzi), avuti %d", amb.handsake)
	}
	for _, q := range ripe.richieste {
		if !strings.Contains(q, "sourceapp=checkmate") {
			t.Fatalf("sourceapp mancante: %s", q)
		}
	}
	if out.Items != nil {
		t.Fatal("iterate è spento per default")
	}
}

func TestIterate(t *testing.T) {
	prepara(t, ripeAS64500(), dnsFinto{ptr: map[string][]string{"203.0.113.1": {"host1.example.com"}}}, nil)
	out := esegui(t, `{"seeds":["203.0.113.0/30"],"iterate":true,"rdap":false}`)
	if len(out.Items) != 1 || out.Items[0] != "203.0.113.1" || out.ItemsPort != "hosts" {
		t.Fatalf("Items = %v su %q", out.Items, out.ItemsPort)
	}
	fs := findings(t, out)
	if len(fs) != 1 || fs[0].Asset != "203.0.113.0/30" {
		t.Fatalf("finding sul seme CIDR: %+v", fs)
	}
}

func TestPTRNonConclusoNessunFinding(t *testing.T) {
	prepara(t, ripeAS64500(), dnsFinto{
		ptr:    map[string][]string{"203.0.113.1": {"host1.example.com"}},
		errori: map[string]bool{"203.0.113.2": true},
	}, nil)
	out := esegui(t, `{"seeds":["203.0.113.0/30"],"resolver":"9.9.9.9"}`)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con un PTR non concluso i finding non vanno emessi")
	}
	if !strings.Contains(fmt.Sprint(out.Data["result"]), "203.0.113.2") {
		t.Fatalf("errore non riportato: %v", out.Data["result"])
	}
	if len(out.Data["ips"].([]string)) != 1 {
		t.Fatal("le uscite restano utilizzabili")
	}
}

func TestRIPEstatGiuNessunFinding(t *testing.T) {
	ripe := ripeAS64500()
	ripe.errori = map[string]int{"announced-prefixes": http.StatusServiceUnavailable}
	prepara(t, ripe, dnsFinto{}, nil)
	out := esegui(t, `{"seeds":["AS64500","203.0.113.0/30"]}`)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con RIPEstat giù per un ASN i finding non vanno emessi")
	}
	if !strings.Contains(fmt.Sprint(out.Data["result"]), "status 503") {
		t.Fatalf("errore non riportato: %v", out.Data["result"])
	}
}

func TestServfailNonBloccaIFinding(t *testing.T) {
	prepara(t, ripeAS64500(), dnsFinto{servfail: map[string]bool{"203.0.113.1": true, "203.0.113.2": true}}, nil)
	out := esegui(t, `{"seeds":["203.0.113.0/30"]}`)
	if fs := findings(t, out); len(fs) != 0 {
		t.Fatalf("nessun IP in uso: %+v", fs)
	}
}
