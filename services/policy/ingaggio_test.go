package policy

import (
	"testing"
)

// ingaggioDi costruisce un Ingaggio dai target (separati da virgola), dalle
// finestre (separate da ";") e dal livello, fallendo il test su un parse non
// valido.
func ingaggioDi(t *testing.T, id uint, livello Intrusivita, targets, finestre string) *Ingaggio {
	t.Helper()
	modelli, err := ParseModelliIngaggio(targets)
	if err != nil {
		t.Fatalf("target %q: %v", targets, err)
	}
	fs, err := ParseFinestreIngaggio(finestre)
	if err != nil {
		t.Fatalf("finestre %q: %v", finestre, err)
	}
	return &Ingaggio{ID: id, Versione: 1, Nome: "prova", Modelli: modelli, Finestre: fs, Livello: livello}
}

// legata è una richiesta net:private legata a un ingaggio, con i bersagli
// dati (già normalizzati) e un'intrusività richiesta esplicita.
func legata(ig *Ingaggio, intr Intrusivita, bersagli ...string) Richiesta {
	return Richiesta{
		WorkflowTeam: "rossi",
		Effetti:      []string{"net:private", "net:public"},
		Bersagli:     NormalizzaBersagli(bersagli),
		Origine:      OrigineManuale,
		Ingaggio:     ig,
		Intrusivita:  intr,
	}
}

// TestIntrusivitaDaEffetti: la derivazione è il più severo degli effetti, a
// prescindere dall'ordine; i livelli d'ingaggio escludono il distruttivo.
func TestIntrusivitaDaEffetti(t *testing.T) {
	casi := []struct {
		eff  []string
		vuol Intrusivita
	}{
		{nil, IntrusivitaPassivo},
		{[]string{"net:public", "net:private"}, IntrusivitaPassivo},
		{[]string{"net:private", "intrusive"}, IntrusivitaAttivo},
		{[]string{"intrusive", "net:public"}, IntrusivitaAttivo},
		{[]string{"net:private", "writes:external"}, IntrusivitaDistruttivo},
		{[]string{"writes:external", "intrusive", "net:public"}, IntrusivitaDistruttivo},
	}
	for _, c := range casi {
		if got := IntrusivitaDaEffetti(c.eff); got != c.vuol {
			t.Errorf("IntrusivitaDaEffetti(%v) = %q, vuol %q", c.eff, got, c.vuol)
		}
	}
	if !IntrusivitaAttivo.Supera(IntrusivitaPassivo) || !IntrusivitaDistruttivo.Supera(IntrusivitaAttivo) {
		t.Fatal("ordine: attivo>passivo, distruttivo>attivo")
	}
	if IntrusivitaPassivo.Supera(IntrusivitaPassivo) || IntrusivitaPassivo.Supera(IntrusivitaAttivo) {
		t.Fatal("passivo non supera passivo né attivo")
	}
	if _, err := ParseLivelloIngaggio("passivo"); err != nil {
		t.Fatalf("passivo valido: %v", err)
	}
	if _, err := ParseLivelloIngaggio("attivo-non-distruttivo"); err != nil {
		t.Fatalf("attivo valido: %v", err)
	}
	for _, s := range []string{"distruttivo", "writes:external", "", "qualcosa"} {
		if _, err := ParseLivelloIngaggio(s); err == nil {
			t.Errorf("ParseLivelloIngaggio(%q) doveva fallire", s)
		}
	}
	// Un livello sconosciuto vale come il più severo (rango massimo): nessun
	// livello noto lo supera, così una soglia malformata non abbassa il
	// controllo.
	if IntrusivitaDistruttivo.Supera(Intrusivita("ignoto")) {
		t.Fatal("un livello sconosciuto vale come il più severo")
	}
}

// TestSenzaIngaggioInvariato: una richiesta senza ingaggio decide esattamente
// come prima (nessun ingaggio ⇒ stadio saltato).
func TestSenzaIngaggioInvariato(t *testing.T) {
	r := Richiesta{WorkflowTeam: "rossi", Effetti: []string{"net:public"}, Origine: OrigineManuale}
	d := Nuovo().Decidi(r)
	if d.Esito != EsitoConsenti || d.Regola != RegolaCompatibilita {
		t.Fatalf("senza ingaggio né regole: compatibilità, non %q %q", d.Esito, d.Regola)
	}
	if d.Netguard != nil {
		t.Fatal("senza controlli nessun ambito")
	}
}
