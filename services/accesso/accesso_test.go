package accesso

import (
	"slices"
	"testing"
)

func TestAccesso(t *testing.T) {
	a := PerTeam([]string{"web", "net", "web"})
	if !slices.Equal(a.Team, []string{"net", "web"}) {
		t.Fatalf("team = %v", a.Team)
	}
	if !a.Vede("") || !a.Vede("web") || a.Vede("altro") {
		t.Error("vede i suoi team e i comuni, non gli altri")
	}
	if a.Gestisce("") || !a.Gestisce("net") || a.Gestisce("altro") {
		t.Error("gestisce i suoi team, non i comuni né gli altri")
	}
	if a.TeamDiDefault() != "" || PerTeam([]string{"web"}).TeamDiDefault() != "web" {
		t.Error("il default è l'unico team")
	}
	if !Pieno.Vede("x") || !Pieno.Gestisce("") || Pieno.Visibili() != nil {
		t.Error("l'accesso pieno vede e gestisce tutto")
	}
	nessuno := PerTeam(nil)
	if !nessuno.Vede("") || nessuno.Gestisce("") || !slices.Equal(nessuno.Visibili(), []string{""}) {
		t.Error("senza team si vede solo il comune")
	}
	for in, want := range map[string]string{" Web ": "web", "a_b-1": "a_b-1", "-x": "", "con spazio": "", "": ""} {
		if got := Normalizza(in); got != want {
			t.Errorf("Normalizza(%q) = %q, atteso %q", in, got, want)
		}
	}
}

func TestNodiDiTutti(t *testing.T) {
	t.Cleanup(func() { ImpostaNodiDiTutti(nodiDiPartenza) })
	if !slices.Equal(NodiDiTutti(), nodiDiPartenza) {
		t.Fatalf("prima dell'avvio = %v, atteso %v", NodiDiTutti(), nodiDiPartenza)
	}
	ImpostaNodiDiTutti([]string{"b@builtin", "", "a@so", "b@builtin"})
	if got := NodiDiTutti(); !slices.Equal(got, []string{"a@so", "b@builtin"}) {
		t.Fatalf("dopo ImpostaNodiDiTutti = %v", got)
	}
	// Il risultato è una copia: chi lo modifica non cambia l'elenco.
	NodiDiTutti()[0] = "x"
	if NodiDiTutti()[0] != "a@so" {
		t.Fatal("NodiDiTutti espone l'elenco interno")
	}
}
