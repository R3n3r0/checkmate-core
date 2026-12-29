package manifestcheck

import (
	"encoding/json"
	"testing"
)

func TestNomiPlugin(t *testing.T) {
	n := NomiPlugin(t)
	for _, atteso := range []string{"port-scan", "tls-check", "notify", "cve-lookup", "http"} {
		if !n[atteso] {
			t.Errorf("%s non trovato tra i plugin", atteso)
		}
	}
	// I nomi delle porte non sono plugin.
	for _, no := range []string{"findings", "host", "result"} {
		if n[no] {
			t.Errorf("%s scambiato per un plugin", no)
		}
	}
}

func TestDecodificaRifiutaCampiSconosciuti(t *testing.T) {
	type cfg struct {
		Host string `json:"host"`
	}
	if _, err := Decodifica[cfg](json.RawMessage(`{"host":"example.com"}`)); err != nil {
		t.Fatalf("config valida rifiutata: %v", err)
	}
	for _, raw := range []string{`{"hots":"example.com"}`, `[]`, ``, `{"host":1}`, `{} {}`} {
		if _, err := Decodifica[cfg](json.RawMessage(raw)); err == nil {
			t.Errorf("%q accettata", raw)
		}
	}
}
