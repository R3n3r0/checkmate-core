package main

import (
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestNormalizzaDominio(t *testing.T) {
	validi := map[string]string{
		"Esempio.COM":      "esempio.com",
		"esempio.it.":      "esempio.it",
		"bücher.de":        "xn--bcher-kva.de",
		"a-b.c-d.xn--p1ai": "a-b.c-d.xn--p1ai",
	}
	for in, atteso := range validi {
		got, err := NormalizzaDominio(in)
		if err != nil || got != atteso {
			t.Errorf("%q: %q, %v (atteso %q)", in, got, err, atteso)
		}
	}
	for _, s := range []string{"", "com", "https://esempio.com", "esempio.com/x", "user@esempio.com", "1.2.3.4",
		"-a.com", "a-.com", "a..com", "a_b.com", "es empio.com", "esempio.c", strings.Repeat("a", 64) + ".com",
		strings.Repeat("a.", 130) + "com", "esempio.com:443", "-oN.com"} {
		if _, err := NormalizzaDominio(s); err == nil {
			t.Errorf("%q: atteso errore", s)
		}
	}
}

func TestRegistrabile(t *testing.T) {
	casi := map[string]string{
		"www.esempio.com":     "esempio.com",
		"esempio.com":         "esempio.com",
		"a.b.esempio.co.uk":   "esempio.co.uk",
		"utente.github.io":    "github.io",
		"x.sconosciuto.zzzzz": "sconosciuto.zzzzz",
	}
	for in, atteso := range casi {
		if got := Registrabile(in); got != atteso {
			t.Errorf("%s: %s, atteso %s", in, got, atteso)
		}
	}
}

func TestConfigNonValide(t *testing.T) {
	for _, c := range []map[string]any{
		{"domain": "esempio.com", "warn_days": 366},
		{"domain": "esempio.com", "warn_days": -1},
		{"domain": "esempio.com", "timeout_ms": 120001},
		{"domain": "esempio.com", "altro": 1},
		{"domain": "http://esempio.com"},
		{},
	} {
		if _, err := prova(c, nil); err == nil {
			t.Errorf("%v: atteso errore", c)
		}
	}
	if _, err := prova(map[string]any{}, map[string]any{"domain": 3}); err == nil {
		t.Error("dominio non stringa: atteso errore")
	}
}

func TestStatoEPP(t *testing.T) {
	casi := map[string]string{
		"client transfer prohibited": "clientTransferProhibited",
		"active":                     "active",
		"serverHold":                 "serverHold",
		"pending delete":             "pendingDelete",
	}
	for in, atteso := range casi {
		if got := statoEPP(in); got != atteso {
			t.Errorf("%q: %q, atteso %q", in, got, atteso)
		}
	}
}

// TestEsempiManifest fa passare la config di ogni esempio dalla stessa
// validazione di Execute, dominio compreso.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, rdapdomain{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		cfg, err := leggiConfig(raw)
		if err != nil {
			return err
		}
		if cfg.Domain != "" {
			_, err = NormalizzaDominio(cfg.Domain)
		}
		return err
	})
}
