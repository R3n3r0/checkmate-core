package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/cloudranges"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestNormalizza(t *testing.T) {
	casi := map[string]string{
		"WWW.Example.COM.":   "www.example.com",
		"*.example.com":      "example.com",
		"bücher.example":     "xn--bcher-kva.example",
		"_dmarc.example.com": "_dmarc.example.com",
	}
	for in, atteso := range casi {
		if got, ok := NormalizzaNome(in); !ok || got != atteso {
			t.Errorf("%q = %q (%v), atteso %q", in, got, ok, atteso)
		}
	}
	for _, no := range []string{"", "localhost", "10.0.0.1", "a..b", "-a.example.com", "example.123", strings.Repeat("a", 64) + ".com"} {
		if _, ok := NormalizzaNome(no); ok {
			t.Errorf("%q accettato", no)
		}
	}
	for _, u := range []string{"ftp://example.com/", "javascript:alert(1)", "https://user:pw@[::1", "http://example.com:99999/"} {
		if _, _, ok := classifica(u); ok {
			t.Errorf("%q accettato", u)
		}
	}
	c, _, ok := classifica("https://user:pw@WWW.example.com:443/")
	if !ok || c.Valore != "https://www.example.com" {
		t.Errorf("url = %+v", c)
	}
	c, _, ok = classifica("http://[2001:db8::1]:8080/x")
	if !ok || c.Valore != "http://[2001:db8::1]:8080/x" || c.Host != "2001:db8::1" {
		t.Errorf("url v6 = %+v", c)
	}
	c, _, ok = classifica("::ffff:203.0.113.9")
	if !ok || c.Valore != "203.0.113.9" {
		t.Errorf("ip mappato = %+v", c)
	}
	if c, _, ok := classifica("www.example.com:8443"); !ok || c.Valore != "www.example.com" {
		t.Errorf("host:porta = %+v", c)
	}
}

func TestIPv6Scope(t *testing.T) {
	installaCloud(t, etichetteFinte{}, nil)
	out := esegui(t, map[string]any{"cidrs": []string{"2001:db8:100::/48"}, "iterate": false},
		map[string]any{"sources": []any{"2001:db8:100::5", "2001:db8:200::5", "www.example.com"}})
	if h := stringhe(out.Data["hosts"]); len(h) != 1 || h[0] != "2001:db8:100::5" {
		t.Fatalf("hosts = %v", h)
	}
	motivi := map[string]string{}
	for _, r := range out.Data["out_of_scope"].([]any) {
		m := r.(map[string]any)
		motivi[m["value"].(string)] = m["reason"].(string)
	}
	if motivi["www.example.com"] != motivoSenzaDomini || motivi["2001:db8:200::5"] != motivoFuori {
		t.Errorf("motivi = %v", motivi)
	}
}

func TestConfigNonValide(t *testing.T) {
	casi := []map[string]any{
		{},
		{"domains": []string{}},
		{"domains": []string{"non valido"}},
		{"cidrs": []string{"0.0.0.0/0"}},
		{"cidrs": []string{"2000::/3"}},
		{"cidrs": []string{"10.0.0.0/33"}},
		{"domains": []string{"example.com"}, "exclude": []string{"%%%"}},
		{"domains": []string{"example.com"}, "exclude_providers": []string{"ovh"}},
		{"domains": []string{"example.com"}, "labels": map[string]any{"inventory": "x"}},
		{"domains": []string{"example.com"}, "labels": map[string]any{"sources": "con spazi"}},
		{"domains": []string{"example.com"}, "max_items": 1001},
		{"domains": []string{"example.com"}, "max_items": -1},
		{"domains": []string{"example.com"}, "expected_inputs": 5},
		{"domains": []string{"example.com"}, "shadow_severity": "critical"},
		{"domains": []string{"example.com"}, "sconosciuto": 1},
	}
	for _, c := range casi {
		if _, err := prova(c, map[string]any{"sources": "www.example.com"}); err == nil {
			t.Errorf("%v: atteso errore", c)
		}
	}
	if _, err := prova(map[string]any{"domains": []string{"example.com"}}, map[string]any{}); err == nil {
		t.Error("senza sources: atteso errore")
	}
	troppi := make([]string, maxDomini+1)
	for i := range troppi {
		troppi[i] = fmt.Sprintf("d%d.example.com", i)
	}
	if _, err := prova(map[string]any{"domains": troppi}, map[string]any{"sources": "x"}); err == nil {
		t.Error("troppi domini: atteso errore")
	}
}

func TestCtxAnnullato(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	raw, _ := json.Marshal(map[string]any{"domains": []string{"example.com"}})
	if _, err := (surfacescope{}).Execute(ctx, plugincontract.Input{Config: raw, Data: map[string]any{"sources": "www.example.com"}}); err == nil {
		t.Fatal("atteso errore con il contesto annullato")
	}
}

func TestManifest(t *testing.T) {
	m := surfacescope{}.Manifest()
	if m.Name != "surface-scope" || m.APIVersion != plugincontract.APIVersion || m.Category != plugincontract.CategoryInventory {
		t.Fatalf("manifest: %+v", m)
	}
	var schema map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &schema); err != nil {
		t.Fatalf("schema non valido: %v", err)
	}
}

// TestEsempiManifest fa passare la config di ogni esempio dalla stessa
// validazione di Execute.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, surfacescope{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		cfg, err := leggiConfig(raw)
		if err != nil {
			return err
		}
		_, err = nuovoAmbito(cfg, cloudranges.Tutti)
		return err
	})
}
