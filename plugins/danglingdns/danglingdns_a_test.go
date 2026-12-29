package main

import (
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"strings"
	"testing"
)

func TestACloud(t *testing.T) {
	a := installa(t, nil)
	d := a.dns
	d.r("app.example.com", "A", 0, "app.example.com A 3.5.1.10")
	d.r("api.example.com", "A", 0, "api.example.com A 3.5.1.20")
	d.r("www.example.com", "A", 0, "www.example.com A 192.0.2.80")
	d.r("old.example.com", "A", 0, "old.example.com A 3.5.1.30")
	d.r("cdn.example.com", "A", 0, "cdn.example.com CNAME x.cloudfront.net.", "x.cloudfront.net A 3.5.9.9")
	d.r("edge.example.com", "A", 0, "edge.example.com A 104.16.1.1")
	d.r("own.example.com", "AAAA", 0, "own.example.com AAAA 2001:db8::10")
	a.sonde["3.5.1.30"] = true
	cloud := []any{map[string]any{"provider": "aws", "host": "3.5.1.20", "address": "3.5.1.20"}}
	out := esegui(t, map[string]any{"checks": []string{"a"}}, map[string]any{
		"hosts":        []any{"app.example.com", "api.example.com", "www.example.com", "old.example.com", "cdn.example.com", "edge.example.com", "own.example.com"},
		"cloud_assets": cloud,
		"netblocks":    []any{"2001:db8::/32"},
	})
	fs := perChiave(t, out)
	f := fs["app.example.com a/3.5.1.10"]
	if len(fs) != 1 || f == nil || f["severity"] != "medium" {
		t.Fatalf("finding = %v", fs)
	}
	ev := f["evidence"].(map[string]any)
	if ev["provider"] != "aws" || ev["region"] != "eu-south-1" || ev["reachable"] != false {
		t.Errorf("evidence = %v", ev)
	}
	stati := map[string]string{}
	for _, r := range out.Data["result"].(map[string]any)["rows"].([]any) {
		m := r.(map[string]any)
		stati[m["host"].(string)] = m["state"].(string)
	}
	attesi := map[string]string{"api.example.com": statoNoto, "www.example.com": statoFuoriCloud, "old.example.com": statoRaggiungibile,
		"cdn.example.com": statoSaltato, "edge.example.com": statoFuoriCloud, "own.example.com": statoNoto}
	for h, s := range attesi {
		if stati[h] != s {
			t.Errorf("%s: stato %q, atteso %q", h, stati[h], s)
		}
	}
}

func TestASenzaInventarioCloud(t *testing.T) {
	a := installa(t, nil)
	a.dns.r("app.example.com", "A", 0, "app.example.com A 3.5.1.10")
	out := esegui(t, map[string]any{"checks": []string{"a", "mx"}}, map[string]any{"hosts": "app.example.com"})
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("senza cloud_assets il controllo a non gira: niente findings")
	}
	if !strings.Contains(fmt.Sprint(out.Data["result"].(map[string]any)["warnings"]), "cloud_assets") {
		t.Errorf("avvisi = %v", out.Data["result"])
	}
}
