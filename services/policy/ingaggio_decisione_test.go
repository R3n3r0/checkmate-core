package policy

import (
	"math/rand"
	"slices"
	"testing"
	"time"
)

// TestIngaggioFinestra: dentro la finestra si consente, fuori serve
// un'approvazione (con l'ambito dell'ingaggio).
func TestIngaggioFinestra(t *testing.T) {
	ig := ingaggioDi(t, 3, IntrusivitaAttivo, "10.0.0.0/16", "lun-ven 08:00-19:00 Europe/Rome")
	roma, err := time.LoadLocation("Europe/Rome")
	if err != nil {
		t.Skipf("fuso Europe/Rome non disponibile: %v", err)
	}
	dentro := time.Date(2026, 3, 4, 10, 0, 0, 0, roma) // mercoledì 10:00
	fuori := time.Date(2026, 3, 7, 10, 0, 0, 0, roma)  // sabato 10:00

	r := legata(ig, IntrusivitaPassivo, "10.0.0.5")
	r.Quando = dentro
	if d := Nuovo().Decidi(r); d.Esito != EsitoConsenti {
		t.Fatalf("dentro finestra: %q (%s)", d.Esito, d.Motivo)
	}
	r.Quando = fuori
	d := Nuovo().Decidi(r)
	if d.Esito != EsitoApprovazione {
		t.Fatalf("fuori finestra: %q (%s)", d.Esito, d.Motivo)
	}
	if d.Netguard == nil || d.Netguard.Modalita != ModalitaApplica {
		t.Fatalf("l'approvazione porta l'ambito in applica: %+v", d.Netguard)
	}
}

// TestIngaggioSogliaIntrusivita: un nodo oltre la soglia dell'ingaggio serve
// un'approvazione; sotto o alla soglia si consente.
func TestIngaggioSogliaIntrusivita(t *testing.T) {
	ig := ingaggioDi(t, 9, IntrusivitaPassivo, "10.0.0.0/16", "")

	if d := Nuovo().Decidi(legata(ig, IntrusivitaPassivo, "10.0.0.5")); d.Esito != EsitoConsenti {
		t.Fatalf("passivo sotto soglia passivo: %q", d.Esito)
	}
	if d := Nuovo().Decidi(legata(ig, IntrusivitaAttivo, "10.0.0.5")); d.Esito != EsitoApprovazione {
		t.Fatalf("attivo oltre soglia passivo: %q (%s)", d.Esito, d.Motivo)
	}
	if d := Nuovo().Decidi(legata(ig, IntrusivitaDistruttivo, "10.0.0.5")); d.Esito != EsitoApprovazione {
		t.Fatalf("distruttivo oltre soglia: %q", d.Esito)
	}

	// Soglia alta: un nodo attivo è alla soglia ⇒ si consente.
	ig2 := ingaggioDi(t, 10, IntrusivitaAttivo, "10.0.0.0/16", "")
	if d := Nuovo().Decidi(legata(ig2, IntrusivitaAttivo, "10.0.0.5")); d.Esito != EsitoConsenti {
		t.Fatalf("attivo alla soglia attivo: %q (%s)", d.Esito, d.Motivo)
	}

	// Intrusività derivata dagli effetti quando non è esplicita.
	r := legata(ig, "", "10.0.0.5")
	r.Effetti = []string{"net:private", "intrusive"}
	if d := Nuovo().Decidi(r); d.Esito != EsitoApprovazione {
		t.Fatalf("intrusive derivato oltre soglia passivo: %q", d.Esito)
	}
}

// TestIngaggioDeterminismo: la stessa Richiesta dà la stessa Decisione a
// prescindere dall'ordine delle regole, dei bersagli e degli effetti.
func TestIngaggioDeterminismo(t *testing.T) {
	ig := ingaggioDi(t, 5, IntrusivitaAttivo, "*.corp.example.com, 10.0.0.0/16", "lun-ven 08:00-19:00 Europe/Rome")
	regole := []Regola{
		{ID: "db:1", Team: "rossi", Origine: OrigineDB, Nome: "appr", Esito: EsitoApprovazione, Effetti: []string{"intrusive"}},
		{ID: "db:2", Team: "*", Origine: OrigineDB, Nome: "appr2", Esito: EsitoApprovazione, Origini: []string{OrigineManuale}},
		{ID: "env:x", Team: "*", Origine: OrigineEnv, Esito: EsitoNega, Segreti: []string{"MAI"}},
	}
	base := Richiesta{
		WorkflowTeam: "rossi",
		Effetti:      []string{"net:private", "net:public", "intrusive"},
		Bersagli:     NormalizzaBersagli([]string{"a.corp.example.com", "b.corp.example.com", "10.0.0.9"}),
		Segreti:      []string{"ALFA", "BETA"},
		Origine:      OrigineManuale,
		Quando:       time.Date(2026, 3, 4, 10, 0, 0, 0, time.UTC),
		Ingaggio:     ig,
	}

	rng := rand.New(rand.NewSource(1))
	var atteso *Decisione
	for giro := 0; giro < 60; giro++ {
		rs := slices.Clone(regole)
		rng.Shuffle(len(rs), func(a, b int) { rs[a], rs[b] = rs[b], rs[a] })
		r := base
		r.Bersagli = slices.Clone(base.Bersagli)
		rng.Shuffle(len(r.Bersagli), func(a, b int) { r.Bersagli[a], r.Bersagli[b] = r.Bersagli[b], r.Bersagli[a] })
		r.Effetti = slices.Clone(base.Effetti)
		rng.Shuffle(len(r.Effetti), func(a, b int) { r.Effetti[a], r.Effetti[b] = r.Effetti[b], r.Effetti[a] })
		r.Segreti = slices.Clone(base.Segreti)
		rng.Shuffle(len(r.Segreti), func(a, b int) { r.Segreti[a], r.Segreti[b] = r.Segreti[b], r.Segreti[a] })

		d := Nuovo(rs...).Decidi(r)
		if atteso == nil {
			atteso = &d
			continue
		}
		if d.Esito != atteso.Esito || d.Regola != atteso.Regola || d.Motivo != atteso.Motivo {
			t.Fatalf("giro %d: decisione diversa\n  %q %q %q\n  %q %q %q", giro,
				d.Esito, d.Regola, d.Motivo, atteso.Esito, atteso.Regola, atteso.Motivo)
		}
		if (d.Netguard == nil) != (atteso.Netguard == nil) {
			t.Fatalf("giro %d: netguard presente in modo diverso", giro)
		}
		if d.Netguard != nil && !slices.Equal(d.Netguard.Voci, atteso.Netguard.Voci) {
			t.Fatalf("giro %d: voci netguard diverse: %v vs %v", giro, d.Netguard.Voci, atteso.Netguard.Voci)
		}
	}
}
