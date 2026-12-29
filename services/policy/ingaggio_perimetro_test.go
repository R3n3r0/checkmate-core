package policy

import (
	"slices"
	"testing"
)

// TestIngaggioPerimetro: dentro il perimetro si consente con l'ambito in
// applica; fuori ⇒ nega; un ingresso incompleto o ambiguo ⇒ nega.
func TestIngaggioPerimetro(t *testing.T) {
	ig := ingaggioDi(t, 7, IntrusivitaAttivo, "*.corp.example.com, 10.0.0.0/16", "")

	d := Nuovo().Decidi(legata(ig, IntrusivitaPassivo, "web.corp.example.com", "10.0.0.5"))
	if d.Esito != EsitoConsenti {
		t.Fatalf("dentro perimetro: %q (%s)", d.Esito, d.Motivo)
	}
	if d.Netguard == nil || d.Netguard.Modalita != ModalitaApplica {
		t.Fatalf("l'ingaggio impone applica: %+v", d.Netguard)
	}
	if !slices.Equal(d.Netguard.Voci, []string{"*.corp.example.com", "10.0.0.0/16"}) {
		t.Fatalf("ambito dell'ingaggio: %v", d.Netguard.Voci)
	}
	if d.Regola != "ingaggio:7" {
		t.Fatalf("regola: %q", d.Regola)
	}

	d = Nuovo().Decidi(legata(ig, IntrusivitaPassivo, "web.corp.example.com", "evil.example.org"))
	if d.Esito != EsitoNega {
		t.Fatalf("fuori perimetro: %q (%s)", d.Esito, d.Motivo)
	}
	if d.Netguard != nil {
		t.Fatal("una nega non porta ambiti")
	}

	// Ingresso incompleto o ambiguo: non si può dire dentro ⇒ nega.
	r := legata(ig, IntrusivitaPassivo, "web.corp.example.com")
	r.BersagliIncompleti = true
	if d := Nuovo().Decidi(r); d.Esito != EsitoNega {
		t.Fatalf("ingresso incompleto: %q", d.Esito)
	}
	r = legata(ig, IntrusivitaPassivo, "web.corp.example.com")
	r.BersagliAmbigui = []string{"ok.example.com:1@evil.com"}
	if d := Nuovo().Decidi(r); d.Esito != EsitoNega {
		t.Fatalf("ingresso ambiguo: %q", d.Esito)
	}
}

// TestIngaggioNegaVince: una regola "nega" o un bersaglio fuori perimetro
// vincono sull'approvazione dell'ingaggio; lo scope non porta un bersaglio
// dentro il perimetro.
func TestIngaggioNegaVince(t *testing.T) {
	ig := ingaggioDi(t, 1, IntrusivitaPassivo, "10.0.0.0/16", "")

	// Una regola "nega" vince sull'ingaggio (che consentirebbe).
	nega := Regola{ID: "db:1", Team: "*", Origine: OrigineDB, Nome: "stop", Esito: EsitoNega}
	d := Nuovo(nega).Decidi(legata(ig, IntrusivitaPassivo, "10.0.0.5"))
	if d.Esito != EsitoNega || d.Regola != "db:1" {
		t.Fatalf("regola nega deve vincere: %q %q", d.Esito, d.Regola)
	}

	// Fuori perimetro con intrusività oltre soglia: nega (perimetro) vince
	// sull'approvazione (soglia): lo scope non porta dentro un bersaglio.
	d = Nuovo().Decidi(legata(ig, IntrusivitaAttivo, "evil.example.org"))
	if d.Esito != EsitoNega {
		t.Fatalf("fuori perimetro vince sull'approvazione: %q (%s)", d.Esito, d.Motivo)
	}
}

// TestIngaggioPerimetroTetto: il perimetro runtime (Decisione.Netguard) di un
// run legato a un ingaggio è SOLO quello dell'ingaggio, mai l'unione con gli
// ambiti del team raccolti dal controllo dei bersagli. Altrimenti un plugin
// legato a un ingaggio ristretto raggiungerebbe a runtime host del team fuori
// dal perimetro approvato (netguard ferma le connessioni scelte dal plugin).
func TestIngaggioPerimetroTetto(t *testing.T) {
	ing := Decisione{
		Esito:    EsitoConsenti,
		Regola:   "ingaggio:7",
		Netguard: &AmbitiNetguard{Modalita: ModalitaApplica, Voci: []string{"*.corp.example.com"}},
	}
	// La "base" porta gli ambiti del team (come li darebbe decidiBersagli):
	// un host del team fuori dall'ingaggio.
	base := Decisione{
		Esito:    EsitoConsenti,
		Netguard: &AmbitiNetguard{Modalita: ModalitaApplica, Voci: []string{"altro.team.example.net"}},
	}

	d := fondiIngaggio(base, ing)
	if d.Netguard == nil {
		t.Fatal("il perimetro dell'ingaggio deve restare")
	}
	if !slices.Equal(d.Netguard.Voci, []string{"*.corp.example.com"}) {
		t.Fatalf("il perimetro runtime deve essere solo quello dell'ingaggio, non l'unione col team: %v", d.Netguard.Voci)
	}
	if slices.Contains(d.Netguard.Voci, "altro.team.example.net") {
		t.Fatal("un host del team fuori dall'ingaggio non deve entrare nel perimetro runtime")
	}
	if d.Netguard.Modalita != ModalitaApplica {
		t.Fatalf("l'ingaggio impone applica: %v", d.Netguard.Modalita)
	}
}
