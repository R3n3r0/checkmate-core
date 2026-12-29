package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestRilevamento(t *testing.T) {
	get := 0
	srv := servizi(t, &get)
	installa(t, &risolutoreFinto{tabella: tabellaTipo()}, srv)
	out := esegui(t, map[string]any{"hosts": tuttiINomi()}, nil)
	fs := perAsset(t, out)

	attesi := map[string][2]string{
		"shop.example.com":   {"shopify", "high"},
		"pages.example.com":  {"github-pages", "high"},
		"app.example.com":    {"azure-websites", "high"},
		"tm.example.com":     {"azure-trafficmanager", "high"},
		"old.example.com":    {keyOrfano, "medium"},
		"bucket.example.com": {"aws-s3", "medium"},
	}
	for host, a := range attesi {
		f, ok := fs[host]
		if !ok {
			t.Errorf("manca il finding di %s", host)
			continue
		}
		if f["key"] != a[0] || f["severity"] != a[1] {
			t.Errorf("%s: key %v severity %v, attesi %v", host, f["key"], f["severity"], a)
		}
	}
	if len(fs) != len(attesi) {
		t.Errorf("finding inattesi: %d, attesi %d", len(fs), len(attesi))
	}
	ev := fs["shop.example.com"]["evidence"].(map[string]any)
	if ev["confirmed_by"] != "http-fingerprint" || ev["fingerprint"] != "Sorry, this shop is currently unavailable." {
		t.Errorf("evidenze shopify: %v", ev)
	}
	if ev := fs["app.example.com"]["evidence"].(map[string]any); ev["confirmed_by"] != "nxdomain" || ev["nxdomain"] != true {
		t.Errorf("evidenze azure: %v", ev)
	}
	// GET solo per i nomi su un servizio con firma che risolvono: shop, pages,
	// pages200, docs. Mai per gli altri.
	if get != 4 {
		t.Errorf("GET di conferma = %d, attese 4", get)
	}
	res := out.Data["result"].(map[string]any)
	if res["vulnerable"] != float64(4) || res["checked"] != float64(len(attesi)+5) {
		t.Errorf("riepilogo: vulnerable %v checked %v", res["vulnerable"], res["checked"])
	}
}

func TestSoloDNS(t *testing.T) {
	get := 0
	srv := servizi(t, &get)
	installa(t, &risolutoreFinto{tabella: tabellaTipo()}, srv)
	out := esegui(t, map[string]any{"hosts": tuttiINomi(), "http_check": false}, nil)
	fs := perAsset(t, out)
	if get != 0 {
		t.Fatalf("GET inviate con http_check spento: %d", get)
	}
	if _, ok := fs["shop.example.com"]; ok {
		t.Errorf("shopify confermato senza GET")
	}
	if fs["app.example.com"]["severity"] != "high" {
		t.Errorf("azure: %v", fs["app.example.com"])
	}
}

func TestErroreDNSNonEmetteFinding(t *testing.T) {
	r := &risolutoreFinto{tabella: tabellaTipo(), errori: map[string]error{"api.example.com": errors.New("il resolver ha risposto ServerFailure")}}
	installa(t, r, nil)
	out := esegui(t, map[string]any{"hosts": []string{"app.example.com", "api.example.com"}}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatalf("findings emessi con un nome senza risposta")
	}
	res := out.Data["result"].(map[string]any)
	if !strings.Contains(fmt.Sprint(res["errors"]), "api.example.com") {
		t.Errorf("errori: %v", res["errors"])
	}
}

func TestGETFallitaNonEmetteFinding(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close() // porta chiusa: la GET fallisce
	installa(t, &risolutoreFinto{tabella: tabellaTipo()}, srv)
	out := esegui(t, map[string]any{"hosts": []string{"shop.example.com"}}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatalf("findings emessi con la GET fallita")
	}
}

func TestIngressoDaSubdomainEnum(t *testing.T) {
	r := &risolutoreFinto{tabella: tabellaTipo()}
	installa(t, r, nil)
	// L'uscita subdomains di subdomain-enum: righe con name.
	righe := []any{
		map[string]any{"name": "app.example.com", "certificates": 2},
		map[string]any{"name": "www.example.com"},
		map[string]any{"name": "APP.example.com."},
		map[string]any{"name": "*.bad"},
	}
	out := esegui(t, map[string]any{"http_check": false}, map[string]any{"hosts": righe})
	if fs := perAsset(t, out); fs["app.example.com"] == nil || len(fs) != 1 {
		t.Fatalf("finding: %v", fs)
	}
	if len(r.chiesti) != 2 {
		t.Errorf("nomi chiesti: %v (attesi 2, senza doppioni)", r.chiesti)
	}
	res := out.Data["result"].(map[string]any)
	if !strings.Contains(fmt.Sprint(res["warnings"]), "1 valori") {
		t.Errorf("avvisi: %v", res["warnings"])
	}

	// Un nome solo, come lo manda subdomain-enum a ogni giro.
	out = esegui(t, map[string]any{"http_check": false}, map[string]any{"subdomain": "tm.example.com"})
	if fs := perAsset(t, out); fs["tm.example.com"] == nil {
		t.Fatalf("nome singolo: %v", fs)
	}
	// Un oggetto con la lista, e un campo scelto con host_path.
	out = esegui(t, map[string]any{"http_check": false, "host_path": "dati.nomi"}, map[string]any{"hosts": map[string]any{"dati": map[string]any{"nomi": "old.example.com, nx.example.com"}}})
	if fs := perAsset(t, out); fs["old.example.com"] == nil || len(fs) != 1 {
		t.Fatalf("host_path: %v", fs)
	}
	out = esegui(t, map[string]any{"http_check": false}, map[string]any{"hosts": map[string]any{"subdomains": []any{"https://app.example.com/login"}}})
	if fs := perAsset(t, out); fs["app.example.com"] == nil {
		t.Fatalf("oggetto subdomains: %v", fs)
	}
}

func TestOltreMaxHosts(t *testing.T) {
	installa(t, &risolutoreFinto{tabella: tabellaTipo()}, nil)
	out := esegui(t, map[string]any{"hosts": []string{"app.example.com", "www.example.com", "tm.example.com"}, "max_hosts": 2, "http_check": false}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatalf("findings emessi con nomi non controllati")
	}
	if res := out.Data["result"].(map[string]any); res["checked"] != float64(2) {
		t.Errorf("controllati: %v", res["checked"])
	}
}
