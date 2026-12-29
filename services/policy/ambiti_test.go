package policy

import (
	"testing"
)

// ambito è una regola consenti del team con i bersagli dati, già letti con
// OpzioniPerimetro.
func ambito(t *testing.T, id, team string, voci ...string) Regola {
	t.Helper()
	r := Regola{ID: id, Team: team, Origine: OrigineDB, Esito: EsitoConsenti}
	for _, v := range voci {
		m, err := ParseModello(v, OpzioniPerimetro)
		if err != nil {
			t.Fatalf("ambito %q: %v", v, err)
		}
		r.Bersagli = append(r.Bersagli, m)
	}
	return r
}

// privata è una richiesta net:private del team con i bersagli dati.
func privata(team string, bersagli ...string) Richiesta {
	return Richiesta{WorkflowTeam: team, Effetti: []string{"net:public", "net:private", "intrusive"}, Bersagli: NormalizzaBersagli(bersagli), Origine: OrigineManuale}
}

// TestModalita: la modalità è quella del team (senza badare alle
// maiuscole), poi quella di "*", poi off; GuardaBersagli è vero solo con
// una modalità accesa.
func TestModalita(t *testing.T) {
	var nullo *Insieme
	if nullo.Modalita("a") != ModalitaOff || nullo.GuardaBersagli() {
		t.Fatal("insieme nil: off")
	}
	i := Nuovo().ConModalita(map[string]Modalita{"a": ModalitaApplica, "b": ModalitaOff})
	if i.Modalita("A") != ModalitaApplica || i.Modalita("b") != ModalitaOff || i.Modalita("c") != ModalitaOff {
		t.Fatalf("modalità senza default: %v %v %v", i.Modalita("A"), i.Modalita("b"), i.Modalita("c"))
	}
	if !i.GuardaBersagli() {
		t.Fatal("con un team in applica si guardano i bersagli")
	}
	i = Nuovo().ConModalita(map[string]Modalita{"*": ModalitaRegistra, "b": ModalitaOff})
	if i.Modalita("c") != ModalitaRegistra || i.Modalita("b") != ModalitaOff {
		t.Fatal("default *")
	}
	if Nuovo().ConModalita(map[string]Modalita{"*": ModalitaOff, "a": ModalitaOff}).GuardaBersagli() {
		t.Fatal("tutte off: i bersagli non si guardano")
	}
	if DaAmbiente(ambiente(map[string]string{EnvSegretiTeam: "A@a"})).GuardaBersagli() {
		t.Fatal("le variabili non accendono il controllo")
	}
	// Unisci tiene le modalità dello store, qualunque sia la posizione.
	env := DaAmbiente(ambiente(map[string]string{EnvSegretiTeam: "A@a"}))
	db := Nuovo(ambito(t, "db:1", "a", "x.example")).ConModalita(map[string]Modalita{"a": ModalitaApplica})
	u := Unisci(env, db)
	if !u.GuardaBersagli() || u.Modalita("a") != ModalitaApplica || len(u.Regole()) != 2 {
		t.Fatalf("unione: %v %d", u.Modalita("a"), len(u.Regole()))
	}
	u = Unisci(Nuovo().ConModalita(map[string]Modalita{"a": ModalitaRegistra, "b": ModalitaApplica}), Nuovo().ConModalita(map[string]Modalita{"a": ModalitaApplica}))
	if u.Modalita("a") != ModalitaApplica || u.Modalita("b") != ModalitaApplica {
		t.Fatal("per lo stesso team vale l'ultimo insieme")
	}
	// Regole copia anche i bersagli.
	rr := db.Regole()
	rr[0].Bersagli[0] = Modello{}
	if db.Regole()[0].Bersagli[0].String() != "x.example" {
		t.Fatal("Regole deve copiare i Bersagli")
	}
}

// TestBersagliOrdine: le regole "nega" vengono prima e vincono anche in
// applica con i bersagli negli ambiti; il controllo vale solo per
// net:private, solo per i workflow di un team, e mai in off.
func TestBersagliOrdine(t *testing.T) {
	env := DaAmbiente(ambiente(map[string]string{EnvSegretiTeam: "S@b"}))
	db := Nuovo(
		ambito(t, "db:1", "a", "10.0.0.0/24"),
		Regola{ID: "db:2", Nome: "niente invasivi", Team: "a", Origine: OrigineDB, Effetti: []string{"intrusive"}, Origini: []string{OrigineAgente}, Esito: EsitoNega},
	).ConModalita(map[string]Modalita{"a": ModalitaApplica, "c": ModalitaApplica})
	i := Unisci(env, db)

	r := privata("a", "10.0.0.5")
	if d := i.Decidi(r); d.Esito != EsitoConsenti || d.Regola != "bersagli:a" || d.SoloRegistra {
		t.Fatalf("dentro ambito: %+v", d)
	}
	r.Origine = OrigineAgente
	if d := i.Decidi(r); d.Esito != EsitoNega || d.Regola != "db:2" {
		t.Fatalf("la regola nega vince: %+v", d)
	}
	r = privata("a", "10.0.0.5")
	r.Segreti = []string{"S"}
	if d := i.Decidi(r); d.Esito != EsitoNega || d.Regola != "env:PLUGIN_SECRET_TEAMS:S" {
		t.Fatalf("la regola env vince: %+v", d)
	}

	// Solo net:public: i suoi "host" sono etichette, non si controllano.
	r = privata("a", "fuori.example")
	r.Effetti = []string{"net:public", "secrets"}
	if d := i.Decidi(r); d.Regola != RegolaCompatibilita || d.Esito != EsitoConsenti {
		t.Fatalf("solo net:public: %+v", d)
	}
	// Workflow comune lanciato da chi non lavora per team (qui un soggetto
	// sconosciuto): escluso, anche con "*" in applica.
	ic := Nuovo(ambito(t, "db:1", "*", "10.0.0.0/24")).ConModalita(map[string]Modalita{"*": ModalitaApplica})
	if d := ic.Decidi(privata("", "fuori.example")); d.Regola != RegolaCompatibilita {
		t.Fatalf("workflow comune: %+v", d)
	}
	// Team in off (senza riga e senza "*").
	if d := i.Decidi(privata("z", "fuori.example")); d.Regola != RegolaCompatibilita {
		t.Fatalf("team off: %+v", d)
	}
	// Team in applica senza ambiti: tutto fuori.
	d := i.Decidi(privata("c", "10.0.0.5"))
	if d.Esito != EsitoNega || d.Regola != "bersagli:c" || d.Motivo != `il bersaglio 10.0.0.5 non è negli ambiti autorizzati del team "c", che non ne ha` {
		t.Fatalf("senza ambiti: %+v", d)
	}
	// Nessun bersaglio dichiarato: si consente, e il motivo dice che il
	// controllo non vede le connessioni decise dal plugin.
	if d := i.Decidi(privata("a")); d.Esito != EsitoConsenti || d.Regola != "bersagli:a" || d.Motivo != "nessun bersaglio dichiarato nella config o negli ingressi" {
		t.Fatalf("senza bersagli: %+v", d)
	}
}

// TestBersagliDefaultEModalita: "*" vale per i team senza una modalità
// propria, una riga del team prende il suo posto; registra consente con
// SoloRegistra e il motivo di applica.
func TestBersagliDefaultEModalita(t *testing.T) {
	regole := []Regola{ambito(t, "db:1", "*", "*.azienda.example"), ambito(t, "db:2", "rete", "10.20.0.0/16")}
	i := Nuovo(regole...).ConModalita(map[string]Modalita{"*": ModalitaApplica, "web": ModalitaRegistra, "vecchio": ModalitaOff})

	// L'ambito "*" vale per tutti i team, quello di rete solo per rete.
	if d := i.Decidi(privata("rete", "10.20.1.1", "db.azienda.example")); d.Esito != EsitoConsenti || d.Motivo != "2 bersagli negli ambiti autorizzati" {
		t.Fatalf("rete: %+v", d)
	}
	if d := i.Decidi(privata("ops", "db.azienda.example")); d.Esito != EsitoConsenti || d.Motivo != "1 bersaglio negli ambiti autorizzati" {
		t.Fatalf("ops con l'ambito *: %+v", d)
	}
	nega := i.Decidi(privata("ops", "10.20.1.1"))
	if nega.Esito != EsitoNega || nega.Regola != "bersagli:ops" || nega.SoloRegistra {
		t.Fatalf("ops fuori: %+v", nega)
	}
	if nega.Motivo != `il bersaglio 10.20.1.1 non è negli ambiti autorizzati del team "ops"` {
		t.Fatalf("motivo: %q", nega.Motivo)
	}
	// Registra: consente, con lo stesso motivo.
	d := i.Decidi(privata("web", "10.20.1.1"))
	if d.Esito != EsitoConsenti || !d.SoloRegistra || d.Regola != "bersagli:web" ||
		d.Motivo != `solo registra: avrebbe negato: il bersaglio 10.20.1.1 non è negli ambiti autorizzati del team "web"` {
		t.Fatalf("registra: %+v", d)
	}
	if d := i.Decidi(privata("web", "a.azienda.example")); d.SoloRegistra || d.Esito != EsitoConsenti {
		t.Fatalf("registra dentro ambito: %+v", d)
	}
	// Off esplicito vince sul default.
	if d := i.Decidi(privata("vecchio", "10.20.1.1")); d.Regola != RegolaCompatibilita {
		t.Fatalf("off: %+v", d)
	}
	// Le regole disabilitate non arrivano all'Insieme (le filtra lo store);
	// le regole consenti di un altro team non contano.
	if d := Nuovo(ambito(t, "db:3", "altro", "10.0.0.1")).ConModalita(map[string]Modalita{"a": ModalitaApplica}).Decidi(privata("a", "10.0.0.1")); d.Esito != EsitoNega {
		t.Fatalf("ambito di un altro team: %+v", d)
	}
}
