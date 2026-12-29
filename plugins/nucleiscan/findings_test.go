package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/risultati.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestInterpretaFixture(t *testing.T) {
	r, err := Interpreta(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Risultati) != 5 {
		t.Fatalf("risultati = %d, attesi 5", len(r.Risultati))
	}
	// La riga di testo e quella senza template-id.
	if r.Scartate != 2 {
		t.Errorf("scartate = %d, attese 2", r.Scartate)
	}
	if r.Troncato {
		t.Error("non doveva essere troncato")
	}
	// tags e reference come stringa, cve-id null: le forme variano fra
	// versioni di nuclei e vanno lette tutte.
	git := r.Risultati[2]
	if fmt.Sprint(git.Info.Tags) != "[config git exposure]" || len(git.Info.Reference) != 1 {
		t.Errorf("tags/reference da stringa: %v %v", git.Info.Tags, git.Info.Reference)
	}
	strano := r.Risultati[4].Info.Classification
	if strano == nil || float64(strano.CVSSScore) != 9.8 || len(strano.CVEID) != 2 {
		t.Errorf("classification con stringhe: %+v", strano)
	}
}

func TestInterpretaRigaTroppoLunga(t *testing.T) {
	riga := `{"template-id":"x","info":{"description":"` + strings.Repeat("a", maxRiga) + `"}}`
	if _, err := Interpreta([]byte(riga)); err == nil {
		t.Fatal("una riga oltre il limite deve dare errore")
	}
}

func TestInterpretaTroncato(t *testing.T) {
	var b strings.Builder
	for i := 0; i <= maxRisultati; i++ {
		fmt.Fprintf(&b, `{"template-id":"t%d","info":{"severity":"low"}}`+"\n", i)
	}
	r, err := Interpreta([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Troncato || len(r.Risultati) != maxRisultati {
		t.Fatalf("troncato=%v risultati=%d", r.Troncato, len(r.Risultati))
	}
}

func TestPulisciURL(t *testing.T) {
	casi := map[string]string{
		"https://u:p@h.example.com/a?b=c#d": "https://h.example.com/a",
		"http://h.example.com/?":            "http://h.example.com/",
		"h.example.com:22":                  "h.example.com:22",
		"user@h.example.com:21":             "h.example.com:21",
		"h.example.com:80?x=1":              "h.example.com:80",
		"https://":                          "(URL non mostrata)",
	}
	for in, atteso := range casi {
		if got := PulisciURL(in); got != atteso {
			t.Errorf("PulisciURL(%q) = %q, atteso %q", in, got, atteso)
		}
	}
}
