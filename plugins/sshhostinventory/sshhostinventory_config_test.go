package main

import (
	"encoding/json"
	"go-va-continous-scanner/plugins/manifestcheck"
	"strings"
	"testing"
)

// --- manifest e config ---

// TestEsempiManifest fa passare la config di ogni esempio da leggiConfig,
// la stessa validazione di Execute.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, sshhostinventory{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = leggiConfig(raw)
		return err
	})
}

func TestConfigRifiutata(t *testing.T) {
	casi := map[string]string{
		"senza chiave host":        `{"user":"u","password_env":"T_PW"}`,
		"senza credenziali":        `{"user":"u","host_key_fingerprints":["SHA256:OI2JPrrTzKPRMkpK6QWOgtMKFpSVO98S/tJkxjhip6c"]}`,
		"valore al posto del nome": `{"user":"u","password_env":"hunter2!","host_key_fingerprints":["SHA256:OI2JPrrTzKPRMkpK6QWOgtMKFpSVO98S/tJkxjhip6c"]}`,
		"sshd senza sudo":          cfgBase + `,"checks":["sshd"]}`,
		"controllo ignoto":         cfgBase + `,"checks":["rm -rf"]}`,
		"impronta malformata":      `{"user":"u","password_env":"T_PW","host_key_fingerprints":["MD5:aa:bb"]}`,
		"cert-authority":           `{"user":"u","password_env":"T_PW","known_hosts":"@cert-authority *.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9mJwjrTzgD6zEii7xtoqab8UqCDXk9SMKU5UllFOqA"}`,
		"campo sconosciuto":        cfgBase + `,"command":"id"}`,
		"utente con spazi":         `{"user":"a b","password_env":"T_PW","host_key_fingerprints":["SHA256:OI2JPrrTzKPRMkpK6QWOgtMKFpSVO98S/tJkxjhip6c"]}`,
		"timeout fuori scala":      cfgBase + `,"timeout_ms":999999}`,
	}
	for nome, raw := range casi {
		if _, err := leggiConfig(json.RawMessage(raw)); err == nil {
			t.Errorf("%s: config accettata", nome)
		}
	}
}

func TestVariabileVuota(t *testing.T) {
	cfg, err := leggiConfig(json.RawMessage(`{"user":"u","password_env":"T_VUOTA","host_key_fingerprints":["SHA256:OI2JPrrTzKPRMkpK6QWOgtMKFpSVO98S/tJkxjhip6c"]}`))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("T_VUOTA", "")
	if _, err := preparaOpzioni(cfg); err == nil || !strings.Contains(err.Error(), "T_VUOTA") {
		t.Fatalf("atteso errore sulla variabile vuota, ho %v", err)
	}
}

func TestHostDaIngresso(t *testing.T) {
	cfg := config{HostPath: "addr"}
	h, err := risolviHost(cfg, map[string]any{"host": map[string]any{"addr": "10.0.0.5"}})
	if err != nil || h != "10.0.0.5" {
		t.Fatalf("host %q, %v", h, err)
	}
	if _, err := risolviHost(config{}, map[string]any{"host": "-oProxyCommand=x"}); err == nil {
		t.Fatal("host con opzione accettato")
	}
	h, _ = risolviHost(config{}, map[string]any{"host": map[string]any{"host": "[2001:db8::1]"}})
	if h != "2001:db8::1" {
		t.Fatalf("IPv6: %q", h)
	}
}
