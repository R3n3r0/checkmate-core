package policy

import (
	"slices"
	"strings"
	"testing"
)

// Caso 6: un workflow comune lanciato da chi lavora per team si controlla
// con gli ambiti dei suoi team più "*" e la modalità più severa fra le
// loro; lanciato da un admin, da un token senza team o da un trigger resta
// fuori.
func TestComuneLanciatoDaUnTeam(t *testing.T) {
	ins := Nuovo(
		ambito(t, "db:1", "rosso", "ok.example.com"),
		ambito(t, "db:2", "blu", "10.1.0.0/24"),
		ambito(t, "db:3", "*", "*.azienda.example"),
		ambito(t, "db:4", "verde", "evil.com"),
	).ConModalita(map[string]Modalita{"rosso": ModalitaRegistra, "blu": ModalitaApplica, "verde": ModalitaOff})
	comune := func(s Soggetto, bersagli ...string) Richiesta {
		r := privata("", bersagli...)
		r.Soggetto = s
		return r
	}
	persona := Soggetto{Tipo: SoggettoPersona, Nome: "anna", Team: "Rosso, blu", PerTeam: true}

	// Dentro l'unione degli ambiti: consente con la regola del lancio.
	d := ins.Decidi(comune(persona, "ok.example.com", "10.1.0.9", "x.azienda.example"))
	if d.Esito != EsitoConsenti || d.SoloRegistra || d.Regola != "bersagli:lancio:blu,rosso" || d.Motivo != "3 bersagli negli ambiti autorizzati" {
		t.Fatalf("dentro: %+v", d)
	}
	// Fuori: la modalità più severa (blu applica) nega.
	d = ins.Decidi(comune(persona, "evil.com"))
	if d.Esito != EsitoNega || d.Regola != "bersagli:lancio:blu,rosso" || !strings.Contains(d.Motivo, "dei team di chi lancia il workflow comune (blu,rosso)") {
		t.Fatalf("fuori: %+v", d)
	}
	// Un'apikey per team col solo rosso: registra.
	d = ins.Decidi(comune(Soggetto{Tipo: SoggettoAPIKey, Team: "rosso", PerTeam: true}, "evil.com"))
	if d.Esito != EsitoConsenti || !d.SoloRegistra || d.Regola != "bersagli:lancio:rosso" {
		t.Fatalf("apikey: %+v", d)
	}
	// Il team in off non spegne gli altri: verde+blu è applica, e gli
	// ambiti di verde valgono.
	if d = ins.Decidi(comune(Soggetto{Tipo: SoggettoPersona, Team: "verde,blu", PerTeam: true}, "evil.com")); d.Esito != EsitoConsenti || d.SoloRegistra || d.Regola != "bersagli:lancio:blu,verde" {
		t.Fatalf("verde e blu: %+v", d)
	}
	if d = ins.Decidi(comune(Soggetto{Tipo: SoggettoPersona, Team: "verde", PerTeam: true}, "x.example")); d.Regola != RegolaCompatibilita {
		t.Fatalf("solo verde, in off: %+v", d)
	}
	// Valori ambigui anche qui.
	r := comune(persona, "ok.example.com")
	r.BersagliAmbigui = []string{`"10.0.0.*" (host)`}
	if d = ins.Decidi(r); d.Esito != EsitoNega {
		t.Fatalf("ambigui: %+v", d)
	}
	// Esclusi: admin (non per team), token, trigger, sconosciuto.
	for _, s := range []Soggetto{
		{Tipo: SoggettoPersona, Ruolo: "admin", Team: "rosso"},
		{Tipo: SoggettoToken, PerTeam: true, Team: "blu"},
		{Tipo: SoggettoTrigger, Nome: "trigger 3"},
		{},
	} {
		if d = ins.Decidi(comune(s, "evil.com")); d.Regola != RegolaCompatibilita {
			t.Fatalf("%+v: %+v", s, d)
		}
	}
	// Per team ma senza team: la modalità e gli ambiti di "*".
	star := Nuovo(ambito(t, "db:3", "*", "*.azienda.example")).ConModalita(map[string]Modalita{"*": ModalitaApplica})
	if d = star.Decidi(comune(Soggetto{Tipo: SoggettoPersona, PerTeam: true}, "evil.com")); d.Esito != EsitoNega || d.Regola != "bersagli:lancio:" {
		t.Fatalf("senza team: %+v", d)
	}
	// Il workflow di un team resta del suo team, chiunque lo lanci.
	r = privata("blu", "ok.example.com")
	r.Soggetto = persona
	if d = ins.Decidi(r); d.Esito != EsitoNega || d.Regola != "bersagli:blu" {
		t.Fatalf("workflow di un team: %+v", d)
	}
}

// TestAmbitiPerNetguard (passo 6b): una decisione che consente con il
// controllo acceso porta gli ambiti per netguard, con la modalità del team:
// le voci dei team e di "*", senza doppioni e in ordine. Senza controllo,
// o quando nega, non ne porta.
func TestAmbitiPerNetguard(t *testing.T) {
	i := Nuovo(
		ambito(t, "db:1", "a", "web.a.example", "10.1.0.0/16"),
		ambito(t, "db:2", "*", "*.lab.example", "web.a.example"),
		ambito(t, "db:3", "b", "b.example"),
	).ConModalita(map[string]Modalita{"a": ModalitaApplica, "b": ModalitaRegistra})

	d := i.Decidi(privata("a", "web.a.example"))
	if d.Esito != EsitoConsenti || d.Netguard == nil || d.Netguard.Modalita != ModalitaApplica ||
		!slices.Equal(d.Netguard.Voci, []string{"*.lab.example", "10.1.0.0/16", "web.a.example"}) {
		t.Fatalf("applica: %+v %+v", d, d.Netguard)
	}
	// Senza bersagli dichiarati consente, e netguard giudica le connessioni.
	if d := i.Decidi(privata("a")); d.Esito != EsitoConsenti || d.Netguard == nil {
		t.Fatalf("senza bersagli: %+v", d)
	}
	if d := i.Decidi(privata("a", "fuori.example")); d.Esito != EsitoNega || d.Netguard != nil {
		t.Fatalf("negata: %+v", d)
	}
	d = i.Decidi(privata("b", "fuori.example"))
	if !d.SoloRegistra || d.Netguard == nil || d.Netguard.Modalita != ModalitaRegistra || !slices.Equal(d.Netguard.Voci, []string{"*.lab.example", "b.example", "web.a.example"}) {
		t.Fatalf("registra: %+v %+v", d, d.Netguard)
	}
	// Team in off, o plugin non net:private: niente ambiti.
	if d := i.Decidi(privata("c", "x.example")); d.Netguard != nil {
		t.Fatalf("off: %+v", d)
	}
	pub := privata("a", "x.example")
	pub.Effetti = []string{"net:public"}
	if d := i.Decidi(pub); d.Netguard != nil || d.Regola != RegolaCompatibilita {
		t.Fatalf("net:public: %+v", d)
	}
	// Un team senza ambiti, in applica: ambiti vuoti, non nil.
	vuoto := Nuovo().ConModalita(map[string]Modalita{"a": ModalitaApplica})
	if d := vuoto.Decidi(privata("a")); d.Netguard == nil || d.Netguard.Voci == nil || len(d.Netguard.Voci) != 0 {
		t.Fatalf("senza ambiti: %+v", d.Netguard)
	}
}

// TestFuoriDaNetguard: un plugin che fa rete fuori da netguard
// (raw_network) in applica parte solo con un controllo preventivo pulito;
// uno che non può ricevere gli ambiti (un .so) in applica non parte mai.
// In registra partono entrambi, e la decisione dice cosa avrebbe negato.
func TestFuoriDaNetguard(t *testing.T) {
	i := Nuovo(ambito(t, "db:1", "a", "10.1.0.0/16")).
		ConModalita(map[string]Modalita{"a": ModalitaApplica, "b": ModalitaRegistra})
	grezza := func(team string, bersagli ...string) Richiesta {
		r := privata(team, bersagli...)
		r.ReteFuoriDaNetguard = true
		return r
	}
	if d := i.Decidi(grezza("a", "10.1.2.3")); d.Esito != EsitoConsenti || d.Regola != "bersagli:a" {
		t.Fatalf("raw pulito: %+v", d)
	}
	d := i.Decidi(grezza("a", "10.9.9.9"))
	if RegolaFuoriDaNetguard != "bersagli:fuori-da-netguard" {
		t.Fatal(RegolaFuoriDaNetguard)
	}
	if d.Esito != EsitoNega || d.Regola != RegolaFuoriDaNetguard ||
		!strings.HasPrefix(d.Motivo, "il plugin fa rete anche fuori da netguard (raw_network)") || !strings.Contains(d.Motivo, "10.9.9.9") {
		t.Fatalf("raw fuori: %+v", d)
	}
	amb := grezza("a", "10.1.2.3")
	amb.BersagliAmbigui = []string{`"10.0.0.*" (host)`}
	if d := i.Decidi(amb); d.Esito != EsitoNega || d.Regola != RegolaFuoriDaNetguard {
		t.Fatalf("raw ambiguo: %+v", d)
	}
	inc := grezza("a", "10.1.2.3")
	inc.BersagliIncompleti = true
	if d := i.Decidi(inc); d.Esito != EsitoNega || d.Regola != RegolaFuoriDaNetguard {
		t.Fatalf("raw incompleto: %+v", d)
	}
	if d := i.Decidi(grezza("b", "10.9.9.9")); d.Esito != EsitoConsenti || !d.SoloRegistra || d.Regola != RegolaFuoriDaNetguard {
		t.Fatalf("raw in registra: %+v", d)
	}

	so := privata("a", "10.1.2.3")
	so.SenzaAmbiti = true
	if d := i.Decidi(so); d.Esito != EsitoNega || d.Regola != RegolaFuoriDaNetguard || d.Netguard != nil ||
		!strings.Contains(d.Motivo, "non può ricevere gli ambiti autorizzati") {
		t.Fatalf(".so in applica: %+v", d)
	}
	so.WorkflowTeam = "b"
	if d := i.Decidi(so); d.Esito != EsitoConsenti || !d.SoloRegistra || d.Regola != RegolaFuoriDaNetguard {
		t.Fatalf(".so in registra: %+v", d)
	}
	so.WorkflowTeam = "c"
	if d := i.Decidi(so); d.Regola != RegolaCompatibilita {
		t.Fatalf(".so in off: %+v", d)
	}
}
