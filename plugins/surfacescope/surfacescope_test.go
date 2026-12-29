package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/cloudranges"
)

// etichetteFinte etichetta gli IP da una tabella di prefissi: nessuno
// snapshot, nessuna rete.
type etichetteFinte map[string]cloudranges.Etichetta

func (e etichetteFinte) Cerca(ip netip.Addr) []cloudranges.Etichetta {
	var out []cloudranges.Etichetta
	for p, et := range e {
		if netip.MustParsePrefix(p).Contains(ip) {
			out = append(out, et)
		}
	}
	return out
}

func installaCloud(t *testing.T, e etichettatore, err error) *int {
	t.Helper()
	chiamate := 0
	vecchio := caricaIndice
	caricaIndice = func(context.Context) (etichettatore, []cloudranges.Fonte, error) {
		chiamate++
		if err != nil {
			return nil, nil, err
		}
		return e, []cloudranges.Fonte{{Provider: "aws", Origine: cloudranges.OrigineSnapshot}}, nil
	}
	t.Cleanup(func() { caricaIndice = vecchio })
	return &chiamate
}

var cloudFinto = etichetteFinte{
	"203.0.113.0/26":  {Provider: "aws", Servizio: "EC2", Regione: "eu-south-1", Prefisso: "203.0.113.0/26"},
	"198.51.100.0/24": {Provider: "cloudflare", Prefisso: "198.51.100.0/24"},
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := prova(cfg, dati)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	// Un giro per JSON, come nel runtime subprocess.
	b, _ := json.Marshal(out)
	var back plugincontract.Output
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	return back
}

func prova(cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	raw, _ := json.Marshal(cfg)
	return surfacescope{}.Execute(context.Background(), plugincontract.Input{Config: raw, Data: dati})
}

func stringhe(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

// subdomainEnum e' l'uscita subdomains di subdomain-enum.
var subdomainEnum = []any{
	map[string]any{"name": "www.example.com", "addresses": []any{"203.0.113.5"}},
	map[string]any{"name": "API.Example.com."},
	map[string]any{"name": "*.example.com"},
	map[string]any{"name": "vpn.partner.example.com"},
	map[string]any{"name": "legacy.example.com"},
	map[string]any{"name": "shop.terzi.example.net"},
	map[string]any{"name": "badexample.com"},
	map[string]any{"name": "senzapunto"},
}

// cloudInventory e' l'uscita assets di cloud-inventory.
var cloudInventory = []any{
	map[string]any{"provider": "aws", "type": "ec2-instance", "host": "203.0.113.10", "address": "203.0.113.10"},
	map[string]any{"provider": "aws", "type": "elb", "host": "lb-1.eu-south-1.elb.amazonaws.com"},
	map[string]any{"provider": "aws", "type": "eip", "host": "198.51.100.7"},
	map[string]any{"provider": "aws", "type": "eip", "host": "192.0.2.99"},
}

func TestScopeEProvenienza(t *testing.T) {
	installaCloud(t, cloudFinto, nil)
	out := esegui(t, map[string]any{
		"domains":           []string{"example.com"},
		"cidrs":             []string{"203.0.113.0/24", "198.51.100.0/24"},
		"exclude":           []string{"*.partner.example.com", "legacy.example.com", "203.0.113.128/25"},
		"exclude_providers": []string{"cloudflare"},
		"labels":            map[string]any{"sources": "crt.sh", "sources_b": "aws"},
		"iterate":           false,
	}, map[string]any{
		"sources":   subdomainEnum,
		"sources_b": cloudInventory,
		"sources_c": "https://www.example.com/login?token=SEGRETO#x, http://203.0.113.10:8080/ 10.0.0.0/8",
	})
	host := stringhe(out.Data["hosts"])
	attesi := []string{"api.example.com", "example.com", "www.example.com", "203.0.113.10"}
	if strings.Join(host, " ") != strings.Join(attesi, " ") {
		t.Fatalf("hosts = %v, attesi %v", host, attesi)
	}
	urls := stringhe(out.Data["urls"])
	if strings.Join(urls, " ") != "http://203.0.113.10:8080 https://www.example.com/login" {
		t.Errorf("urls = %v", urls)
	}
	for _, u := range urls {
		if strings.Contains(u, "SEGRETO") {
			t.Fatal("la query della URL non va riportata")
		}
	}
	motivi := map[string]string{}
	for _, r := range out.Data["out_of_scope"].([]any) {
		m := r.(map[string]any)
		motivi[m["value"].(string)] = m["reason"].(string)
	}
	attesiFuori := map[string]string{
		"vpn.partner.example.com": motivoEscluso, "legacy.example.com": motivoEscluso,
		"shop.terzi.example.net": motivoFuori, "badexample.com": motivoFuori,
		"lb-1.eu-south-1.elb.amazonaws.com": motivoFuori,
		"198.51.100.7":                      motivoProvider, "192.0.2.99": motivoFuori,
	}
	for v, m := range attesiFuori {
		if motivi[v] != m {
			t.Errorf("%s: motivo %q, atteso %q (tutti: %v)", v, motivi[v], m, motivi)
		}
	}
	// Provenienza ed etichette cloud.
	for _, a := range out.Data["assets"].([]any) {
		m := a.(map[string]any)
		switch m["value"] {
		case "www.example.com":
			if s := m["sources"].([]any); len(s) != 2 || s[0] != "crt.sh" || s[1] != "sources_c" {
				t.Errorf("fonti di www = %v", s)
			}
		case "203.0.113.10":
			c := m["cloud"].([]any)[0].(map[string]any)
			if c["provider"] != "aws" || c["service"] != "EC2" {
				t.Errorf("etichetta = %v", c)
			}
		}
	}
	sum := out.Data["summary"].(map[string]any)
	if sum["networks_ignored"] != float64(1) || sum["discarded"] != float64(1) || sum["inventory"] != false {
		t.Errorf("summary = %v", sum)
	}
	// Senza inventario niente uscita findings: nessuno shadow asset da giudicare.
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Error("senza inventario l'uscita findings non deve esserci")
	}
	if out.Items != nil {
		t.Error("con iterate spento niente Items")
	}
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(out.Render, &r); err != nil || len(r.Rows) == 0 {
		t.Fatalf("render = %s", out.Render)
	}
}

func TestItemsPerHost(t *testing.T) {
	installaCloud(t, cloudFinto, nil)
	out := esegui(t, map[string]any{"domains": []string{"example.com"}}, map[string]any{"sources": []any{"b.example.com", "a.example.com", "x.example.org"}})
	if out.ItemsPort != portaHost || len(out.Items) != 2 || out.Items[0] != "a.example.com" {
		t.Fatalf("items = %v su %q", out.Items, out.ItemsPort)
	}
	// Nessun host nello scope: nessun giro.
	out = esegui(t, map[string]any{"domains": []string{"example.com"}}, map[string]any{"sources": []any{"x.example.org"}})
	if out.Items != nil {
		t.Fatalf("items = %v", out.Items)
	}
}
