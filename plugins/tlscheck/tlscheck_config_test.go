package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

// --- bersaglio, config e manifest ---

func TestHostDalDato(t *testing.T) {
	c := nuovaCA(t)
	conRadici(t, c.radici())
	porta := serverTLS(t, foglia(t, &c, opzioniFoglia{nomi: []string{"localhost"}}), tls.VersionTLS12, 0)
	out := esegui(t, `{"host_path":"url","sni":"localhost"}`, map[string]any{
		"host": map[string]any{"url": fmt.Sprintf("https://utente:SEGRETO@127.0.0.1:%d/percorso?token=x", porta)},
	})
	res := out.Data["result"].(map[string]any)
	if res["port"] != porta || res["host"] != "127.0.0.1" || res["reachable"] != true {
		t.Fatalf("risultato = %v", res)
	}
}

func TestBersaglio(t *testing.T) {
	casi := []struct {
		in     string
		porta  int
		host   string
		atteso int
	}{
		{"esempio.it", 0, "esempio.it", 443},
		{"esempio.it:8443", 0, "esempio.it", 8443},
		{"https://esempio.it:9443/x", 0, "esempio.it", 9443},
		{"https://esempio.it:9443/x", 10443, "esempio.it", 10443},
		{"[::1]:8443", 0, "::1", 8443},
		{"::1", 0, "::1", 443},
		{"10.0.0.1", 0, "10.0.0.1", 443},
	}
	for _, c := range casi {
		h, p, err := Bersaglio(c.in, c.porta)
		if err != nil || h != c.host || p != c.atteso {
			t.Errorf("Bersaglio(%q, %d) = %q, %d, %v", c.in, c.porta, h, p, err)
		}
	}
	for _, in := range []string{"esempio.it/percorso", "a b", "-oN x", "esempio.it:99999", "https://:443"} {
		if _, _, err := Bersaglio(in, 0); err == nil {
			t.Errorf("Bersaglio(%q) doveva fallire", in)
		}
	}
	// Una URL con credenziali non finisce nell'errore.
	_, _, err := Bersaglio("https://utente:SEGRETO@es empio/x?token=T", 0)
	if err == nil || strings.Contains(err.Error(), "SEGRETO") || strings.Contains(err.Error(), "token") {
		t.Fatalf("errore = %v", err)
	}
}

func TestLimitiConfig(t *testing.T) {
	casi := map[string]string{
		`{"host":"esempio.it","timeout_ms":3600000}`: "timeout_ms",
		`{"host":"esempio.it","timeout_ms":-1}`:      "timeout_ms",
		`{"host":"esempio.it","port":70000}`:         "port",
		`{"host":"esempio.it","warn_days":99999}`:    "warn_days",
		`{"host":"esempio.it","sni":"a b/c"}`:        "sni",
		`{}`:                                         "host mancante",
	}
	for cfg, campo := range casi {
		_, err := tlscheck{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg)})
		if err == nil || !strings.Contains(err.Error(), campo) {
			t.Errorf("%s: atteso errore su %s, ottenuto %v", cfg, campo, err)
		}
	}
}

func TestManifest(t *testing.T) {
	m := (tlscheck{}).Manifest()
	if m.Name != "tls-check" || m.APIVersion != plugincontract.APIVersion {
		t.Fatalf("manifest = %+v", m)
	}
	var schema map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &schema); err != nil {
		t.Fatalf("schema non JSON: %v", err)
	}
	trovata := false
	for _, p := range m.Outputs {
		trovata = trovata || (p.Name == plugincontract.FindingsPort && p.Type == plugincontract.TypeFindings)
	}
	if !trovata {
		t.Fatal("manca l'uscita findings")
	}
}

func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, tlscheck{}.Manifest(), verificaLimiti)
}
