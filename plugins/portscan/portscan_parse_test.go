package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestParsePorte(t *testing.T) {
	casi := []struct {
		spec   string
		attesi []int
	}{
		{"22,80,443", []int{22, 80, 443}},
		{"8000-8003", []int{8000, 8001, 8002, 8003}},
		// Ordine invertito: si accetta e si normalizza, invece di dare zero porte.
		{"8003-8000", []int{8000, 8001, 8002, 8003}},
		{"web", []int{80, 443, 8000, 8080, 8443, 8888}},
		// Duplicati fra insieme ed elenco: la porta si scansiona una volta sola.
		{"22, 22, 20-23", []int{20, 21, 22, 23}},
		// Senza specifica si ricade su top20.
		{"", top20(t)},
	}
	for _, c := range casi {
		got, err := ParsePorte(c.spec)
		if err != nil {
			t.Errorf("ParsePorte(%q): %v", c.spec, err)
			continue
		}
		if fmt.Sprint(got) != fmt.Sprint(c.attesi) {
			t.Errorf("ParsePorte(%q) = %v, atteso %v", c.spec, got, c.attesi)
		}
	}
}

func top20(t *testing.T) []int {
	t.Helper()
	got, err := ParsePorte("top20")
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestParsePorteNonValide(t *testing.T) {
	for _, spec := range []string{"pippo", "0", "70000", "22-", "-", "8000-abc"} {
		if _, err := ParsePorte(spec); err == nil {
			t.Errorf("ParsePorte(%q) doveva fallire", spec)
		}
	}
}

// L'errore deve dire quali insiemi esistono: altrimenti l'utente non ha modo di
// scoprirli se non leggendo il sorgente.
func TestParsePorteErroreUtile(t *testing.T) {
	_, err := ParsePorte("topcento")
	if err == nil || !strings.Contains(err.Error(), "top20") {
		t.Fatalf("l'errore deve elencare gli insiemi noti, ho %v", err)
	}
}
