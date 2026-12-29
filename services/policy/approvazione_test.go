package policy

import (
	"strings"
	"testing"
	"time"
)

// chiedeApprovazione è una regola del DB che chiede un'approvazione per gli
// effetti dati ai workflow del team.
func chiedeApprovazione(id, nome, team string, effetti ...string) Regola {
	return Regola{ID: id, Nome: nome, Team: team, Origine: OrigineDB, Effetti: effetti, Esito: EsitoApprovazione}
}

// TestApprovazionePrecedenze: nega vince sempre su approvazione, anche se
// meno specifica; il controllo dei bersagli che nega resta una negazione;
// approvazione viene prima del consenso dei bersagli e della compatibilità,
// e porta gli ambiti per netguard.
func TestApprovazionePrecedenze(t *testing.T) {
	appr := chiedeApprovazione("db:5", "rete-interna", "*", "net:private")
	r := privata("web", "10.0.0.5")

	// Solo l'approvazione: la decisione la chiede, con il motivo dell'host.
	d := Nuovo(appr).Decidi(r)
	if d.Esito != EsitoApprovazione || d.Regola != "db:5" || d.Motivo != `la regola "rete-interna" chiede un'approvazione per l'effetto net:private` {
		t.Fatalf("solo approvazione: %+v", d)
	}
	if d.Netguard != nil || d.SoloRegistra {
		t.Fatalf("senza controllo dei bersagli niente ambiti: %+v", d)
	}

	// Una "nega" che si applica vince, anche con team "*" contro una
	// approvazione del team preciso.
	nega := Regola{ID: "db:9", Nome: "niente-intrusivi", Team: "*", Origine: OrigineDB, Effetti: []string{"intrusive"}, Esito: EsitoNega}
	apprWeb := chiedeApprovazione("db:1", "web", "web", "net:private")
	for _, ins := range []*Insieme{Nuovo(appr, nega), Nuovo(nega, appr), Nuovo(apprWeb, nega)} {
		if d := ins.Decidi(r); d.Esito != EsitoNega || d.Regola != "db:9" {
			t.Fatalf("nega deve vincere: %+v", d)
		}
	}

	// Controllo dei bersagli in applica che nega: resta una negazione.
	applica := map[string]Modalita{"web": ModalitaApplica}
	ins := Nuovo(appr, ambito(t, "db:2", "web", "*.web.example")).ConModalita(applica)
	if d := ins.Decidi(r); d.Esito != EsitoNega || !strings.HasPrefix(d.Regola, PrefissoRegolaBersagli) {
		t.Fatalf("bersaglio fuori ambito con approvazione: %+v", d)
	}
	// Dentro gli ambiti: approvazione, con gli ambiti per netguard.
	dentro := privata("web", "app.web.example")
	d = ins.Decidi(dentro)
	if d.Esito != EsitoApprovazione || d.Regola != "db:5" || d.Netguard == nil || d.Netguard.Modalita != ModalitaApplica || len(d.Netguard.Voci) != 1 {
		t.Fatalf("dentro gli ambiti: %+v", d)
	}
	// In registra un bersaglio fuori non nega: approvazione, con il
	// controllo nel motivo e SoloRegistra.
	reg := Nuovo(appr, ambito(t, "db:2", "web", "*.web.example")).ConModalita(map[string]Modalita{"web": ModalitaRegistra})
	d = reg.Decidi(r)
	if d.Esito != EsitoApprovazione || !d.SoloRegistra || !strings.Contains(d.Motivo, "(controllo dei bersagli, solo registra") || d.Netguard == nil {
		t.Fatalf("registra: %+v", d)
	}

	// Approvazione che non si applica (altro effetto, altro team, team
	// escluso): decide il resto, come prima.
	altro := Nuovo(chiedeApprovazione("db:5", "x", "*", "writes:external"))
	if d := altro.Decidi(r); d.Esito != EsitoConsenti || d.Regola != RegolaCompatibilita {
		t.Fatalf("approvazione su altro effetto: %+v", d)
	}
	escluso := chiedeApprovazione("db:5", "x", "*", "net:private")
	escluso.TranneTeam = []string{"WEB"}
	if d := Nuovo(escluso).Decidi(r); d.Esito != EsitoConsenti {
		t.Fatalf("team escluso: %+v", d)
	}
	if d := Nuovo(apprWeb).Decidi(privata("ops", "10.0.0.5")); d.Esito != EsitoConsenti {
		t.Fatalf("altro team: %+v", d)
	}
	// Workflow comuni solo con AncheComuni.
	comune := privata("", "10.0.0.5")
	if d := Nuovo(appr).Decidi(comune); d.Esito != EsitoConsenti {
		t.Fatalf("workflow comune senza include_shared: %+v", d)
	}
	ac := appr
	ac.AncheComuni = true
	if d := Nuovo(ac).Decidi(comune); d.Esito != EsitoApprovazione {
		t.Fatalf("workflow comune con include_shared: %+v", d)
	}
}

// TestApprovazionePiuSpecifica: fra più regole "approvazione" si riporta
// la più specifica, come per le "nega", qualunque sia l'ordine.
func TestApprovazionePiuSpecifica(t *testing.T) {
	tutti := chiedeApprovazione("db:1", "tutti", "*", "net:private")
	web := chiedeApprovazione("db:7", "web", "web", "net:private")
	r := privata("web", "10.0.0.5")
	for _, ins := range []*Insieme{Nuovo(tutti, web), Nuovo(web, tutti)} {
		if d := ins.Decidi(r); d.Esito != EsitoApprovazione || d.Regola != "db:7" {
			t.Fatalf("team preciso prima di *: %+v", d)
		}
	}
}

// TestApprovazioneCondizioni: origini e finestre valgono come per le
// "nega".
func TestApprovazioneCondizioni(t *testing.T) {
	reg := chiedeApprovazione("db:3", "da-api", "*", "net:private")
	reg.Origini = []string{OrigineAPI, OrigineAgente}
	f, err := ParseFinestra("lun-ven 08:00-19:00 UTC")
	if err != nil {
		t.Fatal(err)
	}
	reg.Finestre = []Finestra{f}
	ins := Nuovo(reg)
	r := privata("web", "10.0.0.5")
	r.Origine = OrigineAPI
	r.Quando = time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC) // lunedì
	d := ins.Decidi(r)
	if d.Esito != EsitoApprovazione || d.Motivo != `la regola "da-api" chiede un'approvazione per l'effetto net:private (finestra lun-ven 08:00-19:00 UTC)` {
		t.Fatalf("dentro: %+v", d)
	}
	r.Origine = OrigineManuale
	if d := ins.Decidi(r); d.Esito != EsitoConsenti {
		t.Fatalf("origine manuale: %+v", d)
	}
	r.Origine = OrigineAPI
	r.Quando = time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC) // sabato
	if d := ins.Decidi(r); d.Esito != EsitoConsenti {
		t.Fatalf("fuori dalla finestra: %+v", d)
	}
}

// TestSenzaApprovazioniNullaCambia: le stesse richieste con le stesse
// regole, più una regola "approvazione" che non si applica a nessuna,
// danno le stesse decisioni.
func TestSenzaApprovazioniNullaCambia(t *testing.T) {
	base := []Regola{
		{ID: "db:1", Nome: "n", Team: "*", Origine: OrigineDB, Effetti: []string{"intrusive"}, Origini: []string{OrigineCron}, Esito: EsitoNega},
		ambito(t, "db:2", "web", "*.web.example"),
	}
	mai := chiedeApprovazione("db:3", "mai", "nessuno", "net:private")
	modi := map[string]Modalita{"web": ModalitaApplica}
	prima := Nuovo(base...).ConModalita(modi)
	dopo := Nuovo(append(base, mai)...).ConModalita(modi)
	for _, r := range []Richiesta{privata("web", "a.web.example"), privata("web", "10.0.0.1"), privata("ops", "x"), privata("", "x"),
		{WorkflowTeam: "web", Effetti: []string{"intrusive"}, Origine: OrigineCron}} {
		a, b := prima.Decidi(r), dopo.Decidi(r)
		if a.Esito != b.Esito || a.Regola != b.Regola || a.Motivo != b.Motivo {
			t.Fatalf("decisione cambiata per %+v: %+v / %+v", r, a, b)
		}
	}
}
