package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestDecidiComeAmmessoAlTeam: per ogni lista, segreto e team Decidi nega
// esattamente quando AmmessoAlTeam dava errore, con lo stesso testo.
func TestDecidiComeAmmessoAlTeam(t *testing.T) {
	for _, lista := range listeDiProva {
		ins := DaAmbiente(ambiente(map[string]string{EnvSegretiTeam: lista}))
		for _, nome := range segretiDiProva {
			for _, team := range teamDiProva {
				err := vecchioAmmessoAlTeam(lista, nome, team)
				d := ins.Decidi(Richiesta{WorkflowTeam: team, Segreti: []string{nome}})
				if (err != nil) != (d.Esito == EsitoNega) {
					t.Fatalf("lista %q, %q per %q: errore %v, decisione %+v", lista, nome, team, err, d)
				}
				if err == nil {
					if d.Esito != EsitoConsenti || d.Regola != RegolaCompatibilita {
						t.Fatalf("lista %q, %q per %q: decisione %+v", lista, nome, team, d)
					}
					continue
				}
				if d.Motivo != err.Error() {
					t.Fatalf("lista %q, %q per %q: motivo %q, atteso %q", lista, nome, team, d.Motivo, err.Error())
				}
				if want := "env:PLUGIN_SECRET_TEAMS:" + nome; d.Regola != want {
					t.Fatalf("lista %q, %q per %q: regola %q, attesa %q", lista, nome, team, d.Regola, want)
				}
			}
		}
	}
}

// TestDecidiPiuSegreti: con più segreti basta uno negato, e si riporta lo
// stesso che riportava l'hook scorrendo l'elenco ordinato, in qualunque
// ordine arrivino.
func TestDecidiPiuSegreti(t *testing.T) {
	gruppi := [][]string{
		{"CONDIVISO", "NETBOX_A", "SHODAN"},
		{"CONDIVISO", "NON_ELENCATO", "SHODAN"},
		{"A", "B", "C", "X", "Y", "Z"},
		{"B", "NETBOX_A", "netbox_a"},
		{},
	}
	for _, lista := range listeDiProva {
		ins := DaAmbiente(ambiente(map[string]string{EnvSegretiTeam: lista}))
		for _, g := range gruppi {
			ordinati := slices.Sorted(slices.Values(g))
			rovesci := slices.Clone(ordinati)
			slices.Reverse(rovesci)
			for _, team := range teamDiProva {
				err := vecchioHook(lista, ordinati, team)
				for _, nomi := range [][]string{ordinati, rovesci} {
					d := ins.Decidi(Richiesta{WorkflowTeam: team, Segreti: nomi})
					if (err != nil) != (d.Esito == EsitoNega) {
						t.Fatalf("lista %q, %v per %q: errore %v, decisione %+v", lista, nomi, team, err, d)
					}
					if err != nil && d.Motivo != err.Error() {
						t.Fatalf("lista %q, %v per %q: motivo %q, atteso %q", lista, nomi, team, d.Motivo, err.Error())
					}
				}
			}
		}
	}
}

// TestDecidiDeterministico: la stessa richiesta dà la stessa decisione,
// anche con le regole in un altro ordine, e si riporta la regola più
// specifica.
func TestDecidiDeterministico(t *testing.T) {
	regole := []Regola{
		{ID: "z-tutti", Team: "*", Segreti: []string{"S"}, Esito: EsitoNega},
		{ID: "b-web", Team: "web", Segreti: []string{"S"}, Esito: EsitoNega},
		{ID: "a-tutti", Team: "*", Segreti: []string{"S"}, Esito: EsitoNega},
		{ID: "c-web", Team: "WEB", Segreti: []string{"S"}, Esito: EsitoNega},
		{ID: "consenti", Team: "*", Esito: EsitoConsenti},
	}
	r := Richiesta{
		Soggetto:     Soggetto{Tipo: SoggettoPersona, Nome: "anna", Team: "web", PerTeam: true},
		WorkflowID:   3,
		WorkflowTeam: "Web",
		NodoID:       7,
		PluginID:     "http-scan",
		Effetti:      []string{"net:public"},
		Bersagli:     []string{"example.com"},
		Segreti:      []string{"S"},
		Quando:       time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC),
		Origine:      OrigineManuale,
	}
	prima := Nuovo(regole...).Decidi(r)
	if prima.Esito != EsitoNega || prima.Regola != "b-web" {
		t.Fatalf("decisione %+v, attesa nega da b-web", prima)
	}
	inverse := slices.Clone(regole)
	slices.Reverse(inverse)
	for range 20 {
		if d := Nuovo(inverse...).Decidi(r); d != prima {
			t.Fatalf("decisione %+v, attesa %+v", d, prima)
		}
		if d := Nuovo(regole...).Decidi(r); d != prima {
			t.Fatalf("decisione %+v, attesa %+v", d, prima)
		}
	}
	// Il workflow comune non lo tocca nessuna regola.
	r.WorkflowTeam = ""
	if d := Nuovo(regole...).Decidi(r); d.Esito != EsitoConsenti {
		t.Fatalf("workflow comune: %+v", d)
	}
}

// TestDecidiSenzaRegole: un insieme vuoto, nil o senza variabili consente
// in compatibilità, anche con effetti e bersagli di ogni tipo.
func TestDecidiSenzaRegole(t *testing.T) {
	r := Richiesta{WorkflowTeam: "a", Effetti: []string{"net:private", "intrusive"}, Bersagli: []string{"10.0.0.1"}, Segreti: []string{"X"}}
	for _, ins := range []*Insieme{nil, {}, Nuovo(), DaAmbiente(nil), DaAmbiente(ambiente(nil))} {
		d := ins.Decidi(r)
		if d.Esito != EsitoConsenti || d.Regola != RegolaCompatibilita || !strings.Contains(d.Motivo, "nessuna regola sui bersagli") {
			t.Fatalf("decisione %+v", d)
		}
	}
}

// TestDaAmbienteLeggeSoloLaLista: DaAmbiente non chiede altre variabili, e
// nessun valore dei segreti finisce nella decisione.
func TestDaAmbienteLeggeSoloLaLista(t *testing.T) {
	valori := map[string]string{
		EnvSegretiTeam: "NETBOX_A@a,SHODAN@b",
		"NETBOX_A":     "valore-segreto-netbox",
		"SHODAN":       "valore-segreto-shodan",
	}
	var chieste []string
	ins := DaAmbiente(func(k string) string {
		chieste = append(chieste, k)
		return valori[k]
	})
	if !slices.Equal(chieste, []string{EnvSegretiTeam}) {
		t.Fatalf("variabili lette: %v", chieste)
	}
	d := ins.Decidi(Richiesta{WorkflowTeam: "c", Segreti: []string{"SHODAN", "NETBOX_A"}})
	if d.Esito != EsitoNega || d.Regola != "env:PLUGIN_SECRET_TEAMS:NETBOX_A" {
		t.Fatalf("decisione %+v", d)
	}
	for _, v := range []string{"valore-segreto-netbox", "valore-segreto-shodan"} {
		if strings.Contains(d.Motivo, v) || strings.Contains(d.Regola, v) {
			t.Fatalf("il valore %q è nella decisione %+v", v, d)
		}
	}
	for _, reg := range ins.Regole() {
		if reg.Origine != OrigineEnv || reg.Esito != EsitoNega {
			t.Fatalf("regola %+v", reg)
		}
	}
}

// TestRegoleECopia: Regole ritorna una copia, e Nuovo copia le regole.
func TestRegoleECopia(t *testing.T) {
	src := []Regola{{ID: "r", Team: "*", Segreti: []string{"S"}, Esito: EsitoNega}}
	ins := Nuovo(src...)
	src[0].Esito = EsitoConsenti
	got := ins.Regole()
	got[0].Segreti[0] = "ALTRO"
	if d := ins.Decidi(Richiesta{WorkflowTeam: "a", Segreti: []string{"S"}}); d.Esito != EsitoNega {
		t.Fatalf("decisione %+v", d)
	}
}

func TestNormalizzaBersagli(t *testing.T) {
	got := NormalizzaBersagli([]string{"https://Example.com:443/x", "example.com.", "", "  ", "10.0.0.1:22", "[::1]:443", "b.example.com"})
	want := []string{"10.0.0.1", "::1", "b.example.com", "example.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("NormalizzaBersagli = %v, atteso %v", got, want)
	}
	molti := make([]string, MaxBersagli+50)
	for k := range molti {
		molti[k] = fmt.Sprintf("h%04d.example.com", k)
	}
	if got := NormalizzaBersagli(molti); len(got) != MaxBersagli {
		t.Fatalf("tetto: %d bersagli", len(got))
	}
}
