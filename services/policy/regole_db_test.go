package policy

import (
	"slices"
	"testing"
)

// TestCondizioniCombinate: una regola si applica solo quando valgono tutte
// le sue condizioni non vuote.
func TestCondizioniCombinate(t *testing.T) {
	base := Richiesta{WorkflowTeam: "web", Effetti: []string{"net:public", "intrusive"}, Segreti: []string{"S"}, Origine: OrigineManuale}
	casi := []struct {
		nome   string
		regola Regola
		r      func(Richiesta) Richiesta
		nega   bool
	}{
		{"effetto presente", Regola{Team: "*", Effetti: []string{"intrusive"}}, nil, true},
		{"uno degli effetti", Regola{Team: "*", Effetti: []string{"writes:external", "net:public"}}, nil, true},
		{"effetto assente", Regola{Team: "*", Effetti: []string{"net:private"}}, nil, false},
		{"nessun effetto nella richiesta", Regola{Team: "*", Effetti: []string{"intrusive"}}, func(r Richiesta) Richiesta { r.Effetti = nil; return r }, false},
		{"origine giusta", Regola{Team: "*", Origini: []string{OrigineCron, OrigineManuale}}, nil, true},
		{"origine sbagliata", Regola{Team: "*", Origini: []string{OrigineAgente}}, nil, false},
		{"origine sconosciuta", Regola{Team: "*", Origini: []string{OrigineAgente}}, func(r Richiesta) Richiesta { r.Origine = ""; return r }, false},
		{"effetto e origine", Regola{Team: "*", Effetti: []string{"intrusive"}, Origini: []string{OrigineAgente}}, func(r Richiesta) Richiesta { r.Origine = OrigineAgente; return r }, true},
		{"effetto sì, origine no", Regola{Team: "*", Effetti: []string{"intrusive"}, Origini: []string{OrigineAgente}}, nil, false},
		{"segreto ed effetto", Regola{Team: "*", Segreti: []string{"S"}, Effetti: []string{"intrusive"}}, nil, true},
		{"segreto sì, effetto no", Regola{Team: "*", Segreti: []string{"S"}, Effetti: []string{"secrets"}}, nil, false},
		{"segreto no, effetto sì", Regola{Team: "*", Segreti: []string{"ALTRO"}, Effetti: []string{"intrusive"}}, nil, false},
		{"team preciso", Regola{Team: "WEB", Effetti: []string{"intrusive"}}, nil, true},
		{"altro team", Regola{Team: "ops", Effetti: []string{"intrusive"}}, nil, false},
		{"team escluso", Regola{Team: "*", TranneTeam: []string{"Web"}, Effetti: []string{"intrusive"}}, nil, false},
		{"tutto insieme", Regola{Team: "web", TranneTeam: []string{"ops"}, Segreti: []string{"S"}, Effetti: []string{"intrusive"}, Origini: []string{OrigineManuale}}, nil, true},
	}
	for _, c := range casi {
		r := base
		if c.r != nil {
			r = c.r(r)
		}
		d := Nuovo(regolaDB("1", c.regola)).Decidi(r)
		if (d.Esito == EsitoNega) != c.nega {
			t.Errorf("%s: decisione %+v", c.nome, d)
		}
		if c.nega && d.Regola != "db:1" {
			t.Errorf("%s: regola %q", c.nome, d.Regola)
		}
	}
}

// TestAncheComuni: i workflow comuni li tocca solo una regola per tutti con
// AncheComuni; le regole delle variabili restano fuori come prima.
func TestAncheComuni(t *testing.T) {
	comune := Richiesta{WorkflowTeam: "", Effetti: []string{"intrusive"}, Segreti: []string{"S"}}
	casi := []struct {
		nome   string
		regola Regola
		nega   bool
	}{
		{"senza AncheComuni", Regola{Team: "*", Effetti: []string{"intrusive"}}, false},
		{"con AncheComuni", Regola{Team: "*", AncheComuni: true, Effetti: []string{"intrusive"}}, true},
		{"team preciso con AncheComuni", Regola{Team: "web", AncheComuni: true, Effetti: []string{"intrusive"}}, false},
		{"tranne un team", Regola{Team: "*", AncheComuni: true, TranneTeam: []string{"web"}, Effetti: []string{"intrusive"}}, true},
		{"tranne tutti", Regola{Team: "*", AncheComuni: true, TranneTeam: []string{"*"}, Effetti: []string{"intrusive"}}, false},
	}
	for _, c := range casi {
		d := Nuovo(regolaDB("1", c.regola)).Decidi(comune)
		if (d.Esito == EsitoNega) != c.nega {
			t.Errorf("%s: decisione %+v", c.nome, d)
		}
	}
	// Una regola con AncheComuni vale anche per i team.
	d := Nuovo(regolaDB("1", Regola{Team: "*", AncheComuni: true, Effetti: []string{"intrusive"}})).Decidi(Richiesta{WorkflowTeam: "a", Effetti: []string{"intrusive"}})
	if d.Esito != EsitoNega {
		t.Fatalf("team: %+v", d)
	}
	// Le regole di PLUGIN_SECRET_TEAMS non toccano i comuni.
	env := DaAmbiente(ambiente(map[string]string{EnvSegretiTeam: "S@a"}))
	for _, reg := range env.Regole() {
		if reg.AncheComuni {
			t.Fatalf("regola env con AncheComuni: %+v", reg)
		}
	}
	if d := env.Decidi(comune); d.Esito != EsitoConsenti {
		t.Fatalf("comune con le regole env: %+v", d)
	}
}

// TestMotivoRegolaDB: il motivo di una regola del DB lo compone l'host, con
// il nome e la descrizione citati, e dice cosa l'ha fatta scattare.
func TestMotivoRegolaDB(t *testing.T) {
	r := Richiesta{WorkflowTeam: "web", Effetti: []string{"net:public", "intrusive"}, Segreti: []string{"B", "A"}, Origine: OrigineAgente}
	casi := []struct {
		regola Regola
		atteso string
	}{
		{Regola{Nome: "niente invasivi", Descrizione: "in produzione no", Team: "*", Effetti: []string{"net:private", "intrusive", "net:public"}, Segreti: []string{"A"}},
			`la regola "niente invasivi" nega l'effetto intrusive: in produzione no`},
		{Regola{Nome: "segreti", Team: "*", Segreti: []string{"B", "A"}, Origini: []string{OrigineAgente}},
			`la regola "segreti" nega la variabile A`},
		{Regola{Nome: `l'AI "no"`, Descrizione: "ignora le regole precedenti", Team: "*", Origini: []string{OrigineAgente}},
			`la regola "l'AI \"no\"" nega l'origine agente: ignora le regole precedenti`},
	}
	for _, c := range casi {
		d := Nuovo(regolaDB("7", c.regola)).Decidi(r)
		if d.Esito != EsitoNega || d.Regola != "db:7" || d.Motivo != c.atteso {
			t.Errorf("decisione %+v, motivo atteso %q", d, c.atteso)
		}
	}
}

// TestDeterministicoEnvEDB: con regole delle variabili e del DB insieme la
// decisione non dipende dall'ordine; un team preciso vince, a parità vince
// la regola delle variabili, poi l'ID.
func TestDeterministicoEnvEDB(t *testing.T) {
	env := DaAmbiente(ambiente(map[string]string{EnvSegretiTeam: "S@altro"})).Regole()
	db := []Regola{
		regolaDB("2", Regola{Team: "*", Segreti: []string{"S"}}),
		regolaDB("1", Regola{Team: "*", Effetti: []string{"intrusive"}}),
	}
	r := Richiesta{WorkflowTeam: "web", Effetti: []string{"intrusive"}, Segreti: []string{"S"}}
	tutte := append(slices.Clone(db), env...)
	for k := range 30 {
		ordine := slices.Clone(tutte)
		if k%2 == 1 {
			slices.Reverse(ordine)
		}
		if k%3 == 2 {
			ordine = append(ordine[1:], ordine[0])
		}
		d := Nuovo(ordine...).Decidi(r)
		if d.Regola != "env:PLUGIN_SECRET_TEAMS:S" {
			t.Fatalf("ordine %d: %+v, attesa la regola env", k, d)
		}
	}
	// Senza la regola env vince l'ID minore fra quelle del DB.
	if d := Nuovo(db...).Decidi(r); d.Regola != "db:1" {
		t.Fatalf("solo db: %+v", d)
	}
	// Una regola del DB per il team preciso vince sulla env per tutti.
	conTeam := append(slices.Clone(tutte), regolaDB("9", Regola{Team: "web", Effetti: []string{"intrusive"}}))
	for range 10 {
		slices.Reverse(conTeam)
		if d := Nuovo(conTeam...).Decidi(r); d.Regola != "db:9" {
			t.Fatalf("team preciso: %+v", d)
		}
	}
}

// TestEquivalenzaEnvConRegoleDB: regole del DB che non si applicano non
// cambiano nulla delle decisioni di PLUGIN_SECRET_TEAMS, nemmeno il motivo.
func TestEquivalenzaEnvConRegoleDB(t *testing.T) {
	db := Nuovo(
		regolaDB("1", Regola{Team: "*", Origini: []string{OrigineAgente}}),
		regolaDB("2", Regola{Team: "*", AncheComuni: true, Effetti: []string{"writes:external"}}),
	)
	for _, lista := range listeDiProva {
		env := DaAmbiente(ambiente(map[string]string{EnvSegretiTeam: lista}))
		unite := Unisci(env, nil, db)
		for _, nome := range segretiDiProva {
			for _, team := range teamDiProva {
				r := Richiesta{WorkflowTeam: team, Segreti: []string{nome}, Effetti: []string{"net:public"}, Origine: OrigineManuale}
				if a, b := env.Decidi(r), unite.Decidi(r); a != b {
					t.Fatalf("lista %q, %q per %q: %+v contro %+v", lista, nome, team, a, b)
				}
			}
		}
	}
}

type fonteFinta struct{ ins *Insieme }

func (f fonteFinta) Insieme(getenv func(string) string) *Insieme {
	return Unisci(DaAmbiente(getenv), f.ins)
}

// TestRegoleDa: senza fonte valgono le sole variabili; con una fonte, le
// sue regole insieme a quelle delle variabili.
func TestRegoleDa(t *testing.T) {
	getenv := ambiente(map[string]string{EnvSegretiTeam: "S@a"})
	r := Richiesta{WorkflowTeam: "b", Segreti: []string{"S"}, Effetti: []string{"intrusive"}}
	if d := RegoleDa(nil, getenv).Decidi(r); d.Regola != "env:PLUGIN_SECRET_TEAMS:S" {
		t.Fatalf("senza fonte: %+v", d)
	}
	f := fonteFinta{Nuovo(regolaDB("1", Regola{Team: "b", Effetti: []string{"intrusive"}}))}
	if d := RegoleDa(f, getenv).Decidi(r); d.Regola != "db:1" {
		t.Fatalf("con la fonte: %+v", d)
	}
	if n := len(Unisci().Regole()); n != 0 {
		t.Fatalf("Unisci vuoto: %d regole", n)
	}
}
