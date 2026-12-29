package main

import (
	"context"
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAtteseInIngresso(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ciao")) }))
	defer srv.Close()
	w := watch{ID: "home", Tipo: "http", Bersaglio: srv.URL + "/"}
	attesa := impronta([]byte("status=200\nciao"))
	for _, dati := range []any{
		map[string]any{"home": attesa},
		map[string]any{"home": []any{strings.Repeat("2", 64), "sha256:" + strings.ToUpper(attesa)}},
		[]any{map[string]any{"id": "home", "expected": attesa}},
	} {
		out := esegui(t, config{Watches: []watch{w}}, map[string]any{"expected": dati})
		if out.Data["ok"] != true {
			t.Fatalf("attese %v: %v", dati, out.Data["result"])
		}
		if f := findings(t, out)[0]; f["key"] != "home" || !strings.Contains(f["title"].(string), "corrisponde") {
			t.Fatalf("finding: %v", f)
		}
	}
	// La config vince sull'ingresso.
	w.Attese = []string{strings.Repeat("3", 64)}
	out := esegui(t, config{Watches: []watch{w}}, map[string]any{"expected": map[string]any{"home": attesa}})
	if _, ok := out.Data["changed"]; !ok {
		t.Fatal("le attese della config devono prevalere")
	}
	raw, _ := json.Marshal(config{Watches: []watch{{ID: "home", Tipo: "http", Bersaglio: srv.URL}}})
	if _, err := (changewatch{}).Execute(context.Background(), plugincontract.Input{Config: raw, Data: map[string]any{"expected": map[string]any{"home": "non-hex"}}}); err == nil {
		t.Fatal("impronta non valida in ingresso accettata")
	}
}

func TestValidaConfig(t *testing.T) {
	ok := watch{Tipo: "dns", Bersaglio: "example.com"}
	troppi := make([]watch, maxWatch+1)
	for i := range troppi {
		troppi[i] = watch{Tipo: "dns", Bersaglio: fmt.Sprintf("n%d.example.com", i)}
	}
	cattive := map[string]config{
		"vuota":             {},
		"troppi":            {Watches: troppi},
		"tipo":              {Watches: []watch{{Tipo: "ftp", Bersaglio: "x"}}},
		"senza target":      {Watches: []watch{{Tipo: "dns"}}},
		"record":            {Watches: []watch{{Tipo: "dns", Bersaglio: "example.com", Record: []string{"SOA"}}}},
		"impronta":          {Watches: []watch{{Tipo: "dns", Bersaglio: "example.com", Attese: []string{"abc"}}}},
		"doppione":          {Watches: []watch{ok, ok}},
		"id":                {Watches: []watch{{ID: "con spazi", Tipo: "dns", Bersaglio: "example.com"}}},
		"regex":             {Watches: []watch{{Tipo: "http", Bersaglio: "https://example.com", Ignora: []string{"("}}}},
		"regex lunga":       {Watches: []watch{{Tipo: "http", Bersaglio: "https://example.com", Ignora: []string{strings.Repeat("a", maxLunghezzaRegex+1)}}}},
		"credenziali":       {Watches: []watch{{Tipo: "http", Bersaglio: "https://u:p@example.com/"}}},
		"schema":            {Watches: []watch{{Tipo: "http", Bersaglio: "ftp://example.com/"}}},
		"campo di altri":    {Watches: []watch{{Tipo: "dns", Bersaglio: "example.com", Ignora: []string{"x"}}}},
		"porta":             {Watches: []watch{{Tipo: "tls", Bersaglio: "example.com", Porta: 70000}}},
		"fingerprint_of":    {Watches: []watch{{Tipo: "tls", Bersaglio: "example.com", ImprontaDi: "md5"}}},
		"gravita":           {Watches: []watch{ok}, GravitaCambio: "urgente"},
		"timeout":           {Watches: []watch{ok}, TimeoutMs: maxTimeoutMs + 1},
		"timeout oggetto":   {Watches: []watch{ok}, TimeoutOggettoMs: maxTimeoutOggettoMs + 1},
		"byte":              {Watches: []watch{ok}, MaxByte: maxByteLimite + 1},
		"resolver metadata": {Watches: []watch{ok}, Resolver: "169.254.169.254"},
	}
	for nome, c := range cattive {
		if _, err := validaConfig(c); err == nil {
			t.Errorf("%s: config accettata", nome)
		}
	}
	if _, err := validaConfig(config{Watches: []watch{{Tipo: "http", Bersaglio: "https://example.com/" + strings.Repeat("a", maxLunghezzaURL)}}}); err == nil {
		t.Error("URL troppo lunga accettata")
	}
}

func TestNetguard(t *testing.T) {
	out := esegui(t, config{Watches: []watch{
		{Tipo: "tls", Bersaglio: "169.254.169.254:443"},
		{Tipo: "http", Bersaglio: "http://169.254.169.254/latest/meta-data/"},
	}, TimeoutOggettoMs: 2000}, nil)
	res := out.Data["result"].(map[string]any)
	for _, e := range res["errors"].([]string) {
		if !strings.Contains(e, "netguard") {
			t.Fatalf("errore senza blocco di netguard: %s", e)
		}
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("niente findings se nessun oggetto e' stato osservato")
	}
}

func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, changewatch{}.Manifest(), func(c config) error {
		_, err := validaConfig(c)
		return err
	})
}
