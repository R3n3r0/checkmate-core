package main

import (
	"bufio"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestConfigNonValide(t *testing.T) {
	casi := []map[string]any{
		{"host": "-oN x"}, {"host": "a b"}, {"host": "x", "port": 0.5}, {"host": "x", "port": 65536},
		{"host": "x", "timeout_ms": 999999}, {"host": "x", "anonymous_password": "a@b\r\nDELE x"},
		{"host": "x", "anonymous_password": "nonunamail"}, {"host": "x", "sconosciuto": true},
	}
	for i, c := range casi {
		if _, err := esegui(t, c, nil); err == nil {
			t.Errorf("caso %d %v: atteso errore", i, c)
		}
	}
	if _, err := esegui(t, map[string]any{}, nil); err == nil {
		t.Error("host mancante")
	}
}

func TestLeggiRisposta(t *testing.T) {
	r, err := leggiRisposta(bufio.NewReader(strings.NewReader("211-Features:\r\n AUTH TLS\r\n211 text\r\n211 End\r\n")))
	if err != nil || r.Codice != 211 || len(r.Righe) != 3 {
		t.Fatalf("%v %v", r, err)
	}
	if _, err := leggiRisposta(bufio.NewReader(strings.NewReader("xyz\r\n"))); err == nil {
		t.Error("risposta malformata accettata")
	}
	lunga := "220-a\r\n" + strings.Repeat("riga\r\n", maxRigheRisposta+5)
	if _, err := leggiRisposta(bufio.NewReader(strings.NewReader(lunga))); err == nil {
		t.Error("risposta senza fine accettata")
	}
	if got := cartellaDa(`"/con ""virgolette""" e' la cartella`); got != `/con "virgolette"` {
		t.Errorf("cartellaDa: %q", got)
	}
}

func TestManifest(t *testing.T) {
	m := ftpcheck{}.Manifest()
	var schema map[string]any
	if m.Name != "ftp-check" || m.APIVersion != plugincontract.APIVersion || json.Unmarshal(m.ConfigSchema, &schema) != nil {
		t.Fatalf("manifest: %+v", m)
	}
	ok := false
	for _, p := range m.Outputs {
		ok = ok || (p.Name == plugincontract.FindingsPort && p.Type == plugincontract.TypeFindings)
	}
	if !ok {
		t.Error("porta findings mancante")
	}
}

// TestEsempiManifest fa passare la config di ogni esempio da leggiConfig,
// la stessa validazione di Execute.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, ftpcheck{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = leggiConfig(raw)
		return err
	})
}
