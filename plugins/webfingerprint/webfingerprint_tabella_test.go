package main

import (
	"net/http"
	"strings"
	"testing"

	"go-va-continous-scanner/plugins/eol"
)

func TestMurmur3(t *testing.T) {
	casi := map[string]uint32{
		"":      0,
		"hello": 0x248bfa47,
		"The quick brown fox jumps over the lazy dog": 0x2e4ff723,
	}
	for in, atteso := range casi {
		if got := Murmur3([]byte(in), 0); got != atteso {
			t.Errorf("Murmur3(%q) = %#x, atteso %#x", in, got, atteso)
		}
	}
	// La base64 va spezzata ogni 76 caratteri con un a capo anche in coda.
	lungo := []byte(strings.Repeat("A", 100))
	if HashFavicon(lungo) == int32(Murmur3([]byte("QUFB"), 0)) {
		t.Error("hash della favicon non calcolato sulla base64 a righe")
	}
}

func TestTabellaCoerente(t *testing.T) {
	tab, err := Tabella()
	if err != nil {
		t.Fatal(err)
	}
	if len(tab.Firme) < 50 {
		t.Errorf("solo %d firme", len(tab.Firme))
	}
	for _, f := range tab.Firme {
		if f.EOL != "" && !eol.RegexSlug.MatchString(f.EOL) {
			t.Errorf("%s: slug EOL %q non valido", f.Nome, f.EOL)
		}
	}
	if _, err := compila([]byte(`{"version":"x","technologies":{"a":{"label":"A","implies":["b"]}}}`)); err == nil {
		t.Error("un'implicazione verso una firma assente va rifiutata")
	}
	if _, err := compila([]byte(`{"version":"x","technologies":{"a":{"label":"A","html":["("]}}}`)); err == nil {
		t.Error("un'espressione non valida va rifiutata")
	}
}

func TestImplicazioni(t *testing.T) {
	tab, _ := Tabella()
	r := tab.Riconosci(Segnali{Header: http.Header{"X-Powered-By": {"Next.js 14.1.0"}}})
	nomi := map[string]Rilevata{}
	for _, x := range r {
		nomi[x.Nome] = x
	}
	if nomi["next-js"].Versione != "14.1.0" || nomi["react"].Nome == "" || nomi["nodejs"].Nome == "" {
		t.Errorf("implicazioni = %v", r)
	}
	if nomi["react"].Versione != "" {
		t.Error("una tecnologia implicata non eredita la versione")
	}
}
