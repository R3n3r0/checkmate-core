package plugindocs

import (
	"strings"
	"testing"
)

func TestLookup(t *testing.T) {
	md, ok := Lookup("tls-check")
	if !ok || !strings.Contains(md, "#") {
		t.Fatalf("scheda tls-check mancante o vuota")
	}
	if _, ok := Lookup("agent"); !ok {
		t.Fatalf("scheda dell'agente mancante")
	}
	for _, bad := range []string{"", "inesistente", "../README", "./tls-check", "a/b"} {
		if _, ok := Lookup(bad); ok {
			t.Errorf("Lookup(%q) trovato, atteso no", bad)
		}
	}
	if n := Names(); len(n) == 0 || n[0] > n[len(n)-1] {
		t.Fatalf("Names: %v", n)
	}
}

func TestAliasesPointToCards(t *testing.T) {
	for from, to := range aliases {
		if _, err := cards.ReadFile(to + ".md"); err != nil {
			t.Errorf("alias %q → %q: scheda inesistente", from, to)
		}
	}
}
