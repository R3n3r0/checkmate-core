package webmatch

import (
	"regexp"
	"strings"
	"testing"
)

func TestPrefiltro(t *testing.T) {
	casi := []struct {
		nome   string
		testo  string
		parole []string
		vuoi   bool
	}{
		{"parole vuote passa sempre", "qualunque cosa", nil, true},
		{"parola presente", "contiene akia qui", []string{"akia"}, true},
		{"una fra tante", "solo ghp_", []string{"xox", "ghp_", "glpat"}, true},
		{"nessuna presente", "niente di interessante", []string{"akia", "ghp_"}, false},
		{"match a meta' parola", "mykeyword", []string{"key"}, true},
	}
	for _, c := range casi {
		t.Run(c.nome, func(t *testing.T) {
			if got := Prefiltro(c.testo, c.parole); got != c.vuoi {
				t.Fatalf("Prefiltro(%q, %v) = %v, voluto %v", c.testo, c.parole, got, c.vuoi)
			}
		})
	}
}

func TestPrefiltroNonAbbassaIlTesto(t *testing.T) {
	// Il contratto: il chiamante abbassa una volta sola. Prefiltro confronta
	// cosi' com'e', quindi una parola minuscola non trova testo maiuscolo.
	if Prefiltro("AKIA", []string{"akia"}) {
		t.Fatal("Prefiltro non deve abbassare il testo da solo")
	}
}

func TestVersione(t *testing.T) {
	re := regexp.MustCompile(`v?([0-9][^\s"]*)`)
	casi := []struct {
		nome string
		in   string
		vuoi string
	}{
		{"semplice", "v1.2.3", "1.2.3"},
		{"con suffisso", "v2.0.0-beta", "2.0.0-beta"},
		{"solo major", "v7", "7"},
		{"punto finale tolto", "v1.2.", "1.2"},
	}
	for _, c := range casi {
		t.Run(c.nome, func(t *testing.T) {
			m := re.FindStringSubmatch(c.in)
			if m == nil {
				t.Fatalf("l'espressione di prova non ha trovato %q", c.in)
			}
			if got := Versione(m); got != c.vuoi {
				t.Fatalf("Versione(%v) = %q, voluto %q", m, got, c.vuoi)
			}
		})
	}
}

func TestVersioneScartaNonVersioni(t *testing.T) {
	// Un gruppo che non somiglia a una versione (una parola, un hash) non deve
	// passare per versione.
	for _, s := range []string{"latest", "abcdef0123456789", "stable-channel", ""} {
		m := []string{"intero", s}
		if got := Versione(m); got != "" {
			t.Fatalf("Versione con gruppo %q = %q, voluto \"\"", s, got)
		}
	}
}

func TestVersionePrimoGruppoValido(t *testing.T) {
	// Fra piu' gruppi vince il primo che somiglia a una versione.
	m := []string{"intero", "x", "3.4", "9.9"}
	if got := Versione(m); got != "3.4" {
		t.Fatalf("Versione = %q, voluto 3.4", got)
	}
}

func TestVersioneTroppoLunga(t *testing.T) {
	lunga := "1." + strings.Repeat("2", 40)
	if got := Versione([]string{"intero", lunga}); got != "" {
		t.Fatalf("una versione oltre 30 caratteri non deve passare, avuto %q", got)
	}
}

func TestVersioneSenzaGruppi(t *testing.T) {
	if got := Versione([]string{"soloMatch"}); got != "" {
		t.Fatalf("senza gruppi di cattura Versione deve dare \"\", avuto %q", got)
	}
}

func TestSegnaposto(t *testing.T) {
	esempi := []string{"your_api_key", "CHANGEME", "placeholder", "process.env.TOKEN", "${SECRET}", "<token>", "xxxxxx"}
	for _, s := range esempi {
		if !Segnaposto(s) {
			t.Fatalf("Segnaposto(%q) = false, voluto true", s)
		}
	}
	veri := []string{"AKIAIOSFODNN7EXAMPLEX", "ghp_aBcD1234", "sk_live_abc123def456"}
	for _, s := range veri {
		if s == "AKIAIOSFODNN7EXAMPLEX" {
			continue // contiene EXAMPLE: e' giusto che sia segnaposto
		}
		if Segnaposto(s) {
			t.Fatalf("Segnaposto(%q) = true, voluto false", s)
		}
	}
}

func TestRipetuto(t *testing.T) {
	if !Ripetuto("aaaaaaaa") {
		t.Fatal("8 caratteri uguali devono essere ripetuti")
	}
	if Ripetuto("aaaaaaa") {
		t.Fatal("7 caratteri uguali non bastano")
	}
	if Ripetuto("ab12cd34ef56") {
		t.Fatal("un valore vario non e' ripetuto")
	}
	if !Ripetuto("prefisso00000000suffisso") {
		t.Fatal("una corsa di 8 uguali in mezzo conta")
	}
}
