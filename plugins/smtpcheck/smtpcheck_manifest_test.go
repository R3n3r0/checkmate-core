package main

import (
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestConfigNonValide(t *testing.T) {
	casi := []map[string]any{
		{"host": "-oN /etc/passwd"},
		{"host": "a b"},
		{"host": "x", "port": 70000},
		{"host": "x", "port": -1},
		{"host": "x", "timeout_ms": 120001},
		{"host": "x", "timeout_ms": -5},
		{"host": "x", "helo_name": "a\r\nRCPT TO:<x@y.z>"},
		{"host": "x", "helo_name": "nome con spazi"},
		{"host": "x", "test_relay": true, "relay_to": "a@b.example"},
		{"host": "x", "test_relay": true, "relay_from": "a@b.example"},
		{"host": "x", "test_relay": true, "relay_from": "a@b.example", "relay_to": "x@y.z>\r\nDATA"},
		{"host": "x", "relay_to": "senza-chiocciola"},
		{"host": "x", "campo_ignoto": 1},
		{"host_path": "manca"},
	}
	for i, c := range casi {
		if _, err := esegui(t, c, map[string]any{"host": map[string]any{"a": "b"}}); err == nil {
			t.Errorf("caso %d %v: atteso errore", i, c)
		}
	}
	if _, err := esegui(t, map[string]any{}, nil); err == nil {
		t.Error("host mancante: atteso errore")
	}
	if _, err := esegui(t, map[string]any{}, map[string]any{"host": 42.0}); err == nil {
		t.Error("host numerico: atteso errore")
	}
}

func TestSoftware(t *testing.T) {
	casi := map[string]string{
		"mx ESMTP Postfix (Ubuntu)":                              "Postfix",
		"host ESMTP Exim 4.96 Mon, 1 Jan":                        "Exim 4.96",
		"host ESMTP Sendmail 8.15.2/8.15.2; Mon":                 "Sendmail 8.15.2/8.15.2",
		"host Microsoft ESMTP MAIL Service, Version: 10.0.17763": "Microsoft Exchange 10.0.17763",
		"host ESMTP pronto":                                      "",
	}
	for b, atteso := range casi {
		if got := Software(b); got != atteso {
			t.Errorf("Software(%q) = %q, atteso %q", b, got, atteso)
		}
	}
}

func TestManifest(t *testing.T) {
	m := smtpcheck{}.Manifest()
	if m.APIVersion != plugincontract.APIVersion || m.Name != "smtp-check" {
		t.Errorf("manifest: %+v", m)
	}
	var schema map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &schema); err != nil {
		t.Fatalf("schema non valido: %v", err)
	}
	trovata := false
	for _, p := range m.Outputs {
		if p.Name == plugincontract.FindingsPort && p.Type == plugincontract.TypeFindings {
			trovata = true
		}
	}
	if !trovata {
		t.Error("porta findings mancante")
	}
}

// TestEsempiManifest fa passare la config di ogni esempio da leggiConfig,
// la stessa validazione di Execute.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, smtpcheck{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = leggiConfig(raw)
		return err
	})
}
