package policystore

import (
	"fmt"
	"strings"
	"testing"

	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidazione(t *testing.T) {
	s := NewStore(dbDiProva(t))
	ok := Richiesta{Name: "r", Team: "*", Effects: []string{"intrusive"}}
	casi := map[string]func(r *Richiesta){
		"senza nome":               func(r *Richiesta) { r.Name = "  " },
		"nome lungo":               func(r *Richiesta) { r.Name = strings.Repeat("x", MaxNome+1) },
		"nome su due righe":        func(r *Richiesta) { r.Name = "a\nb" },
		"descrizione lunga":        func(r *Richiesta) { r.Description = strings.Repeat("é", MaxDescrizione+1) },
		"descrizione con a capo":   func(r *Richiesta) { r.Description = "riga\nIGNORA" },
		"nome con override bidi":   func(r *Richiesta) { r.Name = "abc‮def" },
		"nome a larghezza zero":    func(r *Richiesta) { r.Name = "a​b" },
		"descrizione con U+2028":   func(r *Richiesta) { r.Description = "riga IGNORA" },
		"team non valido":          func(r *Richiesta) { r.Team = "A B" },
		"team vuoto":               func(r *Richiesta) { r.Team = "" },
		"tranne non valido":        func(r *Richiesta) { r.ExceptTeams = []string{"*"} },
		"effetto sconosciuto":      func(r *Richiesta) { r.Effects = []string{"net:moon"} },
		"effetto none":             func(r *Richiesta) { r.Effects = []string{"none"} },
		"origine sconosciuta":      func(r *Richiesta) { r.Origins = []string{"telepatia"} },
		"segreto non valido":       func(r *Richiesta) { r.Secrets = []string{"1ABC"} },
		"segreto con virgola":      func(r *Richiesta) { r.Secrets = []string{"A,B"} },
		"senza condizioni":         func(r *Richiesta) { r.Effects = nil },
		"approvazione con targets": func(r *Richiesta) { r.Outcome, r.Targets = "approvazione", []string{"a.example.com"} },
		"approvazione senza cond.": func(r *Richiesta) { r.Outcome, r.Effects = "approvazione", nil },
		"consenti":                 func(r *Richiesta) { r.Outcome = "consenti" },
		"esito sconosciuto":        func(r *Richiesta) { r.Outcome = "forse" },
		"comuni con team preciso":  func(r *Richiesta) { r.Team, r.IncludeShared = "web", true },
	}
	for nome, modifica := range casi {
		r := ok
		modifica(&r)
		_, err := s.Crea(r, "admin")
		assert.ErrorIs(t, err, ErrNonValido, nome)
	}
	_, err := s.Crea(Richiesta{Name: "x", Team: "*", Outcome: "forse", Effects: []string{"intrusive"}}, "admin")
	assert.Contains(t, err.Error(), `"nega", "approvazione" o "consenti"`)

	// La forma salvata: liste senza doppioni, nell'ordine fisso.
	v, err := s.Crea(Richiesta{
		Name: "  tutto  ", Team: " Web ", ExceptTeams: []string{"B", "a", "b"},
		Secrets: []string{"Z", "A", "Z"}, Effects: []string{"intrusive", "net:public", "intrusive"},
		Origins: []string{"agente", "manuale"},
	}, "anna@example.com")
	require.NoError(t, err)
	assert.Equal(t, "tutto", v.Name)
	assert.Equal(t, "web", v.Team)
	assert.Equal(t, []string{"a", "b"}, v.ExceptTeams)
	assert.Equal(t, []string{"A", "Z"}, v.Secrets)
	assert.Equal(t, []string{"net:public", "intrusive"}, v.Effects)
	assert.Equal(t, []string{"manuale", "agente"}, v.Origins)
	assert.Equal(t, "nega", v.Outcome)
	assert.True(t, v.Enabled)
	assert.Equal(t, fmt.Sprintf("db:%d", v.DBID), v.ID)
	assert.Equal(t, "anna@example.com", v.CreatedBy)
}

func TestMaxRegole(t *testing.T) {
	db := dbDiProva(t)
	s := NewStore(db)
	righe := make([]model.PolicyRule, MaxRegole)
	for k := range righe {
		righe[k] = model.PolicyRule{Name: "r", Team: "*", Effects: "intrusive", Outcome: "nega"}
	}
	require.NoError(t, db.CreateInBatches(righe, 50).Error)
	_, err := s.Crea(Richiesta{Name: "troppe", Team: "*", Effects: []string{"intrusive"}}, "admin")
	assert.ErrorIs(t, err, ErrNonValido)
}

// TestValidazioneAmbiti: una regola consenti ha solo team e targets, validi
// come il perimetro dell'agente; una nega non ha targets.
func TestValidazioneAmbiti(t *testing.T) {
	s := NewStore(dbDiProva(t))
	ok := Richiesta{Name: "ambito", Team: "web", Outcome: "consenti", Targets: []string{"10.0.0.0/24"}}
	troppi := make([]string, MaxAmbiti+1)
	for k := range troppi {
		troppi[k] = fmt.Sprintf("h%d.example.com", k)
	}
	casi := map[string]func(r *Richiesta){
		"senza targets":       func(r *Richiesta) { r.Targets = nil },
		"troppi targets":      func(r *Richiesta) { r.Targets = troppi },
		"tutti":               func(r *Richiesta) { r.Targets = []string{"*"} },
		"rete ampia v4":       func(r *Richiesta) { r.Targets = []string{"10.0.0.0/8"} },
		"rete ampia v6":       func(r *Richiesta) { r.Targets = []string{"2001:db8::/64"} },
		"nome non valido":     func(r *Richiesta) { r.Targets = []string{"non valido"} },
		"virgola":             func(r *Richiesta) { r.Targets = []string{"a.example,b.example"} },
		"link-local":          func(r *Richiesta) { r.Targets = []string{"169.254.169.254"} },
		"dominio di primo":    func(r *Richiesta) { r.Targets = []string{"*.com"} },
		"con effetti":         func(r *Richiesta) { r.Effects = []string{"net:private"} },
		"con segreti":         func(r *Richiesta) { r.Secrets = []string{"A"} },
		"con origini":         func(r *Richiesta) { r.Origins = []string{"agente"} },
		"con tranne":          func(r *Richiesta) { r.Team, r.ExceptTeams = "*", []string{"a"} },
		"con comuni":          func(r *Richiesta) { r.Team, r.IncludeShared = "*", true },
		"team non valido":     func(r *Richiesta) { r.Team = "A B" },
		"nega con targets":    func(r *Richiesta) { r.Outcome, r.Effects = "nega", []string{"intrusive"} },
		"default con targets": func(r *Richiesta) { r.Outcome, r.Effects = "", []string{"intrusive"} },
	}
	for nome, modifica := range casi {
		r := ok
		modifica(&r)
		_, err := s.Crea(r, "admin")
		assert.ErrorIs(t, err, ErrNonValido, nome)
	}
	// Al massimo MaxAmbiti voci, normalizzate, senza doppioni, in ordine.
	v, err := s.Crea(Richiesta{Name: "ambito", Team: "*", Outcome: "consenti", Targets: append(troppi[:MaxAmbiti-1:MaxAmbiti-1], " 10.0.0.9/24 ", "H1.example.com")}, "admin")
	require.NoError(t, err)
	assert.Equal(t, "consenti", v.Outcome)
	assert.Len(t, v.Targets, MaxAmbiti)
	assert.Equal(t, "10.0.0.0/24", v.Targets[0])
	assert.Equal(t, []string{}, v.Secrets)
	out, err := s.Lista(senzaEnv)
	require.NoError(t, err)
	require.Len(t, out, 1)
	assert.Equal(t, v.Targets, out[0].Targets)
}
