package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// --- validazione config, dominio, resolver ---

func TestNormalizzaDominio(t *testing.T) {
	validi := map[string]string{
		"esempio.it":                           "esempio.it",
		"Esempio.IT.":                          "esempio.it",
		"https://utente:pw@www.esempio.it/x?y": "www.esempio.it",
		"info@esempio.it":                      "esempio.it",
	}
	for in, atteso := range validi {
		if got, err := NormalizzaDominio(in); err != nil || got != atteso {
			t.Errorf("NormalizzaDominio(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"localhost", "a b.it", "10.0.0.1", "-x.it", "esempio..it", strings.Repeat("a.", 200) + "it"} {
		if _, err := NormalizzaDominio(in); err == nil {
			t.Errorf("NormalizzaDominio(%q) doveva fallire", in)
		}
	}
	if _, err := NormalizzaDominio("https://u:SEGRETO@/x"); err == nil || strings.Contains(err.Error(), "SEGRETO") {
		t.Errorf("errore = %v", err)
	}
}

func TestValidaResolver(t *testing.T) {
	t.Setenv("NETGUARD_BLOCK_PRIVATE", "")
	validi := map[string]string{"1.1.1.1": "1.1.1.1:53", "1.1.1.1:5353": "1.1.1.1:5353", "[2606:4700::1111]:53": "[2606:4700::1111]:53", "": ""}
	for in, atteso := range validi {
		if got, err := ValidaResolver(in); err != nil || got != atteso {
			t.Errorf("ValidaResolver(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"dns.google", "1.1.1.1:0", "1.1.1.1:99999", "169.254.169.254:53", "x;y"} {
		if _, err := ValidaResolver(in); err == nil {
			t.Errorf("ValidaResolver(%q) doveva fallire", in)
		}
	}
}

func TestLimitiConfig(t *testing.T) {
	casi := map[string]string{
		`{"domain":"esempio.it","timeout_ms":999999}`:          "timeout_ms",
		`{"domain":"esempio.it","resolver":"169.254.169.254"}`: "resolver",
		`{}`: "dominio mancante",
	}
	for cfg, atteso := range casi {
		conRisolutore(t, &finto{})
		_, err := dnsmail{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg)})
		if err == nil || !strings.Contains(err.Error(), atteso) {
			t.Errorf("%s: atteso errore %q, ottenuto %v", cfg, atteso, err)
		}
	}
}

func TestNameserverDiSistema(t *testing.T) {
	p := t.TempDir() + "/resolv.conf"
	if err := os.WriteFile(p, []byte("# commento\nsearch lan\nnameserver 192.0.2.53\nnameserver 192.0.2.54\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := nameserverDiSistema(p); got != "192.0.2.53:53" {
		t.Fatalf("nameserver = %q", got)
	}
	if got := nameserverDiSistema(p + ".assente"); got != "" {
		t.Fatalf("file assente = %q", got)
	}
}
