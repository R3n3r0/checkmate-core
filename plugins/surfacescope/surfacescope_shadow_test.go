package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/cloudranges"
)

func TestShadowAsset(t *testing.T) {
	installaCloud(t, cloudFinto, nil)
	inventario := []any{
		map[string]any{"hostname": "www.example.com", "owner": "web"},
		"*.int.example.com",
		"203.0.113.0/28",
		"riga non valida!",
	}
	cfg := map[string]any{"domains": []string{"example.com"}, "cidrs": []string{"203.0.113.0/24"}, "expected_inputs": 2, "iterate": false}
	dati := map[string]any{
		"sources":   []any{"www.example.com", "db.int.example.com", "dev.example.com", "203.0.113.5", "203.0.113.40"},
		"sources_b": []any{map[string]any{"asset": "example.com", "kind": "subdomain", "key": "staging.example.com", "title": "x"}},
		"inventory": inventario,
	}
	out := esegui(t, cfg, dati)
	lista, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok {
		t.Fatalf("manca findings: %v", out.Data["summary"])
	}
	chiavi := map[string]map[string]any{}
	for _, v := range lista {
		f := v.(map[string]any)
		if f["kind"] != kindShadow || f["severity"] != "medium" {
			t.Errorf("finding = %v", f)
		}
		chiavi[f["key"].(string)] = f
	}
	for _, k := range []string{"name/dev.example.com", "name/staging.example.com", "name/example.com", "ip/203.0.113.40"} {
		if chiavi[k] == nil {
			t.Errorf("manca %s: %v", k, chiavi)
		}
	}
	for _, k := range []string{"name/www.example.com", "name/db.int.example.com", "ip/203.0.113.5"} {
		if chiavi[k] != nil {
			t.Errorf("%s e' nell'inventario", k)
		}
	}
	if f := chiavi["ip/203.0.113.40"]; f != nil && f["asset"] != "203.0.113.40" {
		t.Errorf("asset = %v", f["asset"])
	}
	if f := chiavi["name/staging.example.com"]; f != nil {
		if s := f["evidence"].(map[string]any)["sources"].([]any); len(s) != 1 || s[0] != "sources_b" {
			t.Errorf("fonti = %v", s)
		}
	}

	// Una fonte attesa non arrivata: niente findings, cosi' gli shadow asset
	// aperti non si risolvono.
	delete(dati, "sources_b")
	out = esegui(t, cfg, dati)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con una fonte mancante l'uscita findings non deve esserci")
	}
	if w := out.Data["summary"].(map[string]any)["warnings"]; !strings.Contains(fmt.Sprint(w), "expected_inputs") {
		t.Errorf("avvisi = %v", w)
	}

	// Inventario che copre tutto: findings vuota, che chiude gli aperti.
	cfg["expected_inputs"] = 1
	dati["inventory"] = []any{"*.example.com", "example.com", "203.0.113.0/24"}
	out = esegui(t, cfg, dati)
	if l, ok := out.Data[plugincontract.FindingsPort].([]any); !ok || len(l) != 0 {
		t.Fatalf("findings = %v", out.Data[plugincontract.FindingsPort])
	}
}

func TestCapEsplicito(t *testing.T) {
	installaCloud(t, cloudFinto, nil)
	var nomi []any
	for i := 0; i < 30; i++ {
		nomi = append(nomi, fmt.Sprintf("h%d.example.com", i))
	}
	_, err := prova(map[string]any{"domains": []string{"example.com"}, "max_items": 20}, map[string]any{"sources": nomi})
	if err == nil || !strings.Contains(err.Error(), "max_items") {
		t.Fatalf("atteso errore sul tetto, ottenuto %v", err)
	}
}

func TestTroncatoNienteFinding(t *testing.T) {
	installaCloud(t, cloudFinto, nil)
	var b strings.Builder
	for i := 0; i < maxCandidati+10; i++ {
		fmt.Fprintf(&b, "h%d.example.org ", i)
	}
	out := esegui(t, map[string]any{"domains": []string{"example.com"}}, map[string]any{"sources": b.String(), "inventory": []any{"x.example.com"}})
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con l'ingresso troncato l'uscita findings non deve esserci")
	}
	if out.Data["summary"].(map[string]any)["truncated"] != true {
		t.Error("truncated atteso")
	}
}

func TestDeriveURLs(t *testing.T) {
	installaCloud(t, cloudFinto, nil)
	out := esegui(t, map[string]any{"domains": []string{"example.com"}, "derive_urls": true, "iterate": false},
		map[string]any{"sources": []any{"a.example.com", "https://b.example.com:8443/app", "c.example.org"}})
	urls := stringhe(out.Data["urls"])
	if strings.Join(urls, " ") != "https://a.example.com https://b.example.com:8443/app" {
		t.Fatalf("urls = %v", urls)
	}
}

func TestCloudNonDisponibile(t *testing.T) {
	installaCloud(t, nil, errors.New("snapshot illeggibile"))
	out := esegui(t, map[string]any{"cidrs": []string{"203.0.113.0/24"}, "iterate": false}, map[string]any{"sources": "203.0.113.1"})
	if h := stringhe(out.Data["hosts"]); len(h) != 1 {
		t.Fatalf("hosts = %v", h)
	}
	// Con exclude_providers le etichette sono necessarie: errore.
	if _, err := prova(map[string]any{"cidrs": []string{"203.0.113.0/24"}, "exclude_providers": []string{"fastly"}}, map[string]any{"sources": "203.0.113.1"}); err == nil {
		t.Fatal("atteso errore senza elenchi cloud")
	}
	// Senza IP gli elenchi non si caricano nemmeno.
	n := installaCloud(t, cloudFinto, nil)
	esegui(t, map[string]any{"domains": []string{"example.com"}}, map[string]any{"sources": "www.example.com"})
	if *n != 0 {
		t.Errorf("elenchi cloud caricati %d volte senza IP", *n)
	}
}

func TestSnapshotVero(t *testing.T) {
	// Lo snapshot incorporato di cloudranges si carica senza rete.
	idx, fonti, err := caricaIndice(context.Background())
	if err != nil || idx == nil || len(fonti) == 0 {
		t.Fatalf("snapshot: %v", err)
	}
	for _, f := range fonti {
		if f.Origine != cloudranges.OrigineSnapshot {
			t.Errorf("%s: origine %s", f.Provider, f.Origine)
		}
	}
}
