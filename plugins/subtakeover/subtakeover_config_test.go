package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigNonValida(t *testing.T) {
	installa(t, &risolutoreFinto{}, nil)
	casi := []map[string]any{
		{"hosts": []string{"a.example.com"}, "sconosciuto": true},
		{"hosts": []string{"a.example.com"}, "concurrency": 51},
		{"hosts": []string{"a.example.com"}, "max_hosts": 1001},
		{"hosts": []string{"a.example.com"}, "timeout_ms": 700000},
		{"hosts": []string{"a.example.com"}, "scheme": "ftp"},
		{"hosts": []string{"a.example.com"}, "resolver": "dns.google"},
		{"hosts": []string{"a.example.com"}, "resolver": "1.1.1.1:0"},
		{"hosts": []string{"-a.example.com"}},
		{"hosts": []string{"10.0.0.1"}},
		{"hosts": []string{"localhost"}},
		{},
	}
	for _, c := range casi {
		if _, err := prova(context.Background(), c, nil); err == nil {
			t.Errorf("config %v accettata", c)
		}
	}
	if _, err := prova(context.Background(), map[string]any{}, map[string]any{"hosts": []any{42, "x"}}); err == nil {
		t.Errorf("ingresso senza nomi validi accettato")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := prova(ctx, map[string]any{"hosts": []string{"a.example.com"}}, nil); err == nil {
		t.Errorf("contesto annullato accettato")
	}
}

func TestResolverDiSistemaMancante(t *testing.T) {
	installa(t, &risolutoreFinto{}, nil)
	percorsoResolvConf = filepath.Join(t.TempDir(), "assente")
	if _, err := prova(context.Background(), map[string]any{"hosts": []string{"a.example.com"}}, nil); err == nil || !strings.Contains(err.Error(), "resolver") {
		t.Fatalf("errore = %v", err)
	}
}

func TestValidaResolver(t *testing.T) {
	for in, atteso := range map[string]string{"1.1.1.1": "1.1.1.1:53", "9.9.9.9:5353": "9.9.9.9:5353", "2001:db8::1": "[2001:db8::1]:53", "[2001:db8::1]:53": "[2001:db8::1]:53"} {
		if got, err := ValidaResolver(in); err != nil || got != atteso {
			t.Errorf("ValidaResolver(%q) = %q, %v", in, got, err)
		}
	}
}

func TestCatalogo(t *testing.T) {
	if len(Catalogo) < 20 {
		t.Fatalf("catalogo di %d servizi", len(Catalogo))
	}
	casi := map[string]string{
		"bucket.s3.amazonaws.com":                      "aws-s3",
		"bucket.s3-website-us-east-1.amazonaws.com":    "aws-s3",
		"bucket.s3.eu-central-1.amazonaws.com":         "aws-s3",
		"bucket.s3-website.eu-central-1.amazonaws.com": "aws-s3",
		"org.github.io":                                "github-pages",
		"app.herokuapp.com":                            "heroku",
		"x.cloudapp.azure.com":                         "azure-cloudapp",
		"x.azurewebsites.net":                          "azure-websites",
		"x.trafficmanager.net":                         "azure-trafficmanager",
		"shops.myshopify.com":                          "shopify",
		"j.sni.global.fastly.net":                      "fastly",
		"site.netlify.app":                             "netlify",
		"acme.zendesk.com":                             "zendesk",
		"evilgithub.io":                                "",
		"github.io.attacker.example":                   "",
		"amazonaws.com":                                "",
	}
	for target, id := range casi {
		s, _ := TrovaServizio([]string{target})
		got := ""
		if s != nil {
			got = s.ID
		}
		if got != id {
			t.Errorf("%s: servizio %q, atteso %q", target, got, id)
		}
	}
	for _, rotto := range []string{
		`{"services":[]}`,
		`{"services":[{"service":"Bad ID","name":"x","cname":["a.com"],"nxdomain":true}]}`,
		`{"services":[{"service":"a","name":"x","cname":["com"],"nxdomain":true}]}`,
		`{"services":[{"service":"a","name":"x","cname":["a.com"]}]}`,
		`{"services":[{"service":"a","name":"x","cname":["a.com"],"fingerprint":["404"]}]}`,
		`{"services":[{"service":"a","name":"x","cname":["a.com"],"nxdomain":true},{"service":"a","name":"y","cname":["b.com"],"nxdomain":true}]}`,
		`{"services":[{"service":"dangling-cname","name":"x","cname":["a.com"],"nxdomain":true}]}`,
		`{"services":[{"service":"a","name":"x","cname":["a.com"],"nxdomain":true,"extra":1}]}`,
	} {
		if _, err := leggiCatalogo([]byte(rotto)); err == nil {
			t.Errorf("catalogo accettato: %s", rotto)
		}
	}
}

func TestNormalizzaHost(t *testing.T) {
	for in, atteso := range map[string]string{
		"Shop.Example.COM.":            "shop.example.com",
		"https://a.example.com:8443/x": "a.example.com",
		"_dmarc.example.com":           "_dmarc.example.com",
	} {
		if got, ok := NormalizzaHost(in); !ok || got != atteso {
			t.Errorf("NormalizzaHost(%q) = %q, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "localhost", "192.0.2.1", "a..b", "a.-b.com", "*.example.com", strings.Repeat("a", 64) + ".com"} {
		if _, ok := NormalizzaHost(in); ok {
			t.Errorf("NormalizzaHost(%q) accettato", in)
		}
	}
}
