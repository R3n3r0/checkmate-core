package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestEsempi(t *testing.T) {
	b, _ := Bersaglio("https://app.example.com")
	manifestcheck.Esempi(t, nucleiscan{}.Manifest(), func(c config) error {
		imp, err := Valida(c)
		if err != nil {
			return err
		}
		if c.Target != "" {
			if b, err = Bersaglio(c.Target); err != nil {
				return err
			}
		}
		Argomenti(imp, b, false)
		return nil
	})
}

func TestLeggiConfigRifiutaCampiSconosciuti(t *testing.T) {
	if _, err := leggiConfig(json.RawMessage(`{"severites":["high"]}`)); err == nil {
		t.Fatal("un campo sconosciuto deve essere rifiutato")
	}
	if _, err := leggiConfig(json.RawMessage(`{"severities":["high"],"retries":0}`)); err != nil {
		t.Fatal(err)
	}
}

func TestValida(t *testing.T) {
	zero, tre := 0, 3
	imp, err := Valida(config{Retries: &zero})
	if err != nil {
		t.Fatal(err)
	}
	if imp.rateLimit != 50 || imp.concorrenza != 10 || imp.timeoutReq != 10 || imp.ritentativi != 0 || imp.timeout != 5*time.Minute || !imp.findingCVE {
		t.Errorf("default: %+v", imp)
	}
	if imp, _ := Valida(config{Retries: &tre, Tags: []string{" CVE ", "cve", "exposure"}}); imp.ritentativi != 3 || len(imp.tags) != 2 {
		t.Errorf("normalizzazione: %+v", imp)
	}

	quattro := 4
	cattive := []config{
		{Severities: []string{"grave"}},
		{Tags: []string{"cve,rce"}},
		{Tags: []string{"-tags"}},
		{Tags: []string{"fuzz"}},
		{Tags: []string{"default-login"}},
		{Tags: []string{"OAST"}},
		{ExcludeTags: []string{"a b"}},
		{TemplateIDs: []string{"CVE-2021-1,git"}},
		{ExcludeIDs: []string{"../x"}},
		{Templates: []string{"../etc"}},
		{Templates: []string{"/etc/passwd"}},
		{Templates: []string{"http/../../etc"}},
		{Templates: []string{"http/./cves"}},
		{Templates: []string{"http/cves,code"}},
		{RateLimit: 501},
		{RateLimit: -1},
		{Concurrency: 51},
		{RequestTimeoutS: 61},
		{Retries: &quattro},
		{TimeoutMs: 1000},
		{TimeoutMs: 600000},
		{Tags: make([]string, maxVoci+1)},
	}
	for _, c := range cattive {
		if _, err := Valida(c); err == nil {
			t.Errorf("config accettata: %+v", c)
		}
	}
	if _, err := Valida(config{Templates: []string{"http/cves/2024/", "http/exposures/configs/git-config.yaml"}}); err != nil {
		t.Errorf("percorsi validi rifiutati: %v", err)
	}
}

func TestBersaglio(t *testing.T) {
	casi := []struct {
		in, perNuclei, asset, host string
		porte                      string
	}{
		{"https://User:Pw@App.Example.com/base/?q=1#f", "https://App.Example.com/base/?q=1", "https://app.example.com/base", "app.example.com", "[443]"},
		{"http://192.0.2.30:8080", "http://192.0.2.30:8080", "http://192.0.2.30:8080", "192.0.2.30", "[8080]"},
		{"http://[2001:db8::1]/", "http://[2001:db8::1]/", "http://[2001:db8::1]", "2001:db8::1", "[80]"},
		{"Shop.Example.com", "shop.example.com", "shop.example.com", "shop.example.com", "[443 80]"},
		{"192.0.2.5:8443", "192.0.2.5:8443", "192.0.2.5", "192.0.2.5", "[8443]"},
		{"2001:db8::5", "2001:db8::5", "2001:db8::5", "2001:db8::5", "[443 80]"},
		{"[2001:db8::5]:8080", "[2001:db8::5]:8080", "2001:db8::5", "2001:db8::5", "[8080]"},
	}
	for _, c := range casi {
		b, err := Bersaglio(c.in)
		if err != nil {
			t.Errorf("%q rifiutato: %v", c.in, err)
			continue
		}
		if b.perNuclei != c.perNuclei || b.asset != c.asset || b.host != c.host || jsonDi(b.porte) != strings.ReplaceAll(c.porte, " ", ",") {
			t.Errorf("%q = %+v", c.in, b)
		}
	}

	for _, in := range []string{
		"", "-silent", "ftp://h.example.com", "https://a.example.com,https://b.example.com",
		"h.example.com -o /tmp/x", "10.0.0.0/24", "h_x.example.com", "https://-x.example.com",
		"h.example.com:0", "h.example.com:99999", "https://h.example.com:abc", "fe80::1%eth0",
		"https://" + strings.Repeat("a", maxLunghezzaURL),
	} {
		if _, err := Bersaglio(in); err == nil {
			t.Errorf("bersaglio %q accettato", in)
		}
	}
	// L'errore non riporta la query, che puo' contenere un token.
	_, err := Bersaglio("https://h_x.example.com/?token=SEGRETO")
	if err == nil || strings.Contains(err.Error(), "SEGRETO") {
		t.Errorf("errore: %v", err)
	}
}

func jsonDi(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
