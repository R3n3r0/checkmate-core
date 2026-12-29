package policy

import (
	"strings"
	"testing"
	"time"

	// I test non dipendono dai fusi installati sulla macchina.
	_ "time/tzdata"
)

func TestDecidiConFinestre(t *testing.T) {
	roma := mustLoc(t, "Europe/Rome")
	in := time.Date(2026, 11, 30, 10, 0, 0, 0, roma)
	fuoriOrario := time.Date(2026, 11, 30, 21, 0, 0, 0, roma)
	richiesta := func(q time.Time) Richiesta {
		return Richiesta{WorkflowTeam: "web", Effetti: []string{"net:public", "intrusive"}, Quando: q}
	}
	ins := Nuovo(regolaConFinestre(t, false, "sab,dom 00:00-24:00 UTC", "lun-ven 08:00-19:00 Europe/Rome"))
	d := ins.Decidi(richiesta(in))
	if d.Esito != EsitoNega || d.Regola != "db:7" {
		t.Fatalf("dentro la finestra: %+v", d)
	}
	if want := `la regola "niente-invasivi-in-orario" nega l'effetto intrusive (finestra lun-ven 08:00-19:00 Europe/Rome)`; d.Motivo != want {
		t.Fatalf("motivo %q, atteso %q", d.Motivo, want)
	}
	if d := ins.Decidi(richiesta(fuoriOrario)); d.Esito != EsitoConsenti {
		t.Fatalf("fuori dalla finestra: %+v", d)
	}
	// Senza l'effetto la finestra non basta.
	if d := ins.Decidi(Richiesta{WorkflowTeam: "web", Effetti: []string{"net:public"}, Quando: in}); d.Esito != EsitoConsenti {
		t.Fatalf("senza intrusive: %+v", d)
	}
	if !ins.HaFinestre() || Nuovo(Regola{ID: "x", Team: "*", Effetti: []string{"intrusive"}, Esito: EsitoNega}).HaFinestre() || (*Insieme)(nil).HaFinestre() {
		t.Fatal("HaFinestre")
	}

	// Fuori dalle finestre: si nega tranne che in manutenzione.
	man := Nuovo(regolaConFinestre(t, true, "sab 22:00-06:00 Europe/Rome", "mer 12:00-13:00 Europe/Rome"))
	d = man.Decidi(richiesta(in))
	if d.Esito != EsitoNega {
		t.Fatalf("fuori dalla manutenzione: %+v", d)
	}
	if !strings.HasSuffix(d.Motivo, "(fuori dalle finestre sab 22:00-06:00 Europe/Rome; mer 12:00-13:00 Europe/Rome)") {
		t.Fatalf("motivo %q", d.Motivo)
	}
	if d := man.Decidi(richiesta(time.Date(2026, 12, 6, 3, 0, 0, 0, roma))); d.Esito != EsitoConsenti {
		t.Fatalf("domenica alle 3, nella manutenzione del sabato: %+v", d)
	}

	// Con Quando zero si usa l'ora attuale: una finestra di tutto il tempo
	// nega sempre, quella opposta mai.
	sempre := Nuovo(regolaConFinestre(t, false, "* 00:00-24:00 UTC"))
	if d := sempre.Decidi(richiesta(time.Time{})); d.Esito != EsitoNega {
		t.Fatalf("ora zero, finestra sempre: %+v", d)
	}
	mai := Nuovo(regolaConFinestre(t, true, "* 00:00-24:00 UTC"))
	if d := mai.Decidi(richiesta(time.Time{})); d.Esito != EsitoConsenti {
		t.Fatalf("ora zero, fuori da una finestra sempre: %+v", d)
	}

	// Regole copia anche le finestre.
	regole := ins.Regole()
	regole[0].Finestre[0] = Finestra{}
	if ins.Regole()[0].Finestre[0].String() != "sab,dom 00:00-24:00 UTC" {
		t.Fatal("Regole non copia le finestre")
	}
}
