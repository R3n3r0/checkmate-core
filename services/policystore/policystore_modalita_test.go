package policystore

import (
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestModalita: le modalità si scrivono, si elencano e si cancellano; ogni
// scrittura cambia la versione, e la decisione in memoria le vede subito
// su questa istanza e al controllo sulle altre. Applica è disponibile
// (ApplicaDisponibile, dal passo 6b).
func TestModalita(t *testing.T) {
	db := dbDiProva(t)
	s, altra := NewStore(db), NewStore(db)
	require.True(t, s.AccettaApplica())
	require.NoError(t, s.Carica())
	require.NoError(t, altra.Carica())
	assert.False(t, s.Insieme(senzaEnv).GuardaBersagli(), "senza righe: off ovunque")
	assert.Equal(t, policy.RegolaCompatibilita, s.Insieme(senzaEnv).Decidi(privata).Regola)

	for nome, prova := range map[string]func() error{
		"team non valido": func() error { _, err := s.ImpostaModalita("A B", "applica", "admin"); return err },
		"team vuoto":      func() error { _, err := s.ImpostaModalita("", "applica", "admin"); return err },
		"modo ignoto":     func() error { _, err := s.ImpostaModalita("web", "forse", "admin"); return err },
		"modo vuoto":      func() error { _, err := s.ImpostaModalita("web", "", "admin"); return err },
		"cancella male":   func() error { _, err := s.EliminaModalita("A B", "admin"); return err },
	} {
		assert.ErrorIs(t, prova(), ErrModalitaNonValida, nome)
	}

	_, err := s.Crea(Richiesta{Name: "rete web", Team: "web", Outcome: "consenti", Targets: []string{"10.0.0.0/24"}}, "admin")
	require.NoError(t, err)
	v0, _ := s.versione(db)
	m, err := s.ImpostaModalita(" Web ", "applica", "anna@example.com")
	require.NoError(t, err)
	assert.Equal(t, ModalitaTeam{Team: "web", Mode: "applica", UpdatedBy: "anna@example.com", UpdatedAt: m.UpdatedAt}, m)
	v1, _ := s.versione(db)
	assert.NotEqual(t, v0, v1, "la scrittura di una modalità cambia la versione")
	assert.True(t, s.Insieme(senzaEnv).GuardaBersagli())
	d := s.Insieme(senzaEnv).Decidi(privata)
	assert.Equal(t, policy.EsitoConsenti, d.Esito)
	assert.Equal(t, "bersagli:web", d.Regola)
	fuori := privata
	fuori.Bersagli = []string{"10.9.9.9"}
	assert.Equal(t, policy.EsitoNega, s.Insieme(senzaEnv).Decidi(fuori).Esito)

	// L'altra istanza la vede al controllo.
	assert.Equal(t, policy.RegolaCompatibilita, altra.Insieme(senzaEnv).Decidi(fuori).Regola)
	altra.Controlla()
	assert.Equal(t, policy.EsitoNega, altra.Insieme(senzaEnv).Decidi(fuori).Esito)

	// Sostituire, il default "*", l'elenco in ordine.
	_, err = s.ImpostaModalita("web", "registra", "admin")
	require.NoError(t, err)
	d = s.Insieme(senzaEnv).Decidi(fuori)
	assert.True(t, d.SoloRegistra)
	_, err = s.ImpostaModalita("*", "applica", "admin")
	require.NoError(t, err)
	lista, err := s.ListaModalita()
	require.NoError(t, err)
	require.Len(t, lista, 2)
	assert.Equal(t, "*", lista[0].Team)
	assert.Equal(t, "web", lista[1].Team)
	assert.Equal(t, "registra", lista[1].Mode)
	ops := fuori
	ops.WorkflowTeam = "ops"
	assert.Equal(t, policy.EsitoNega, s.Insieme(senzaEnv).Decidi(ops).Esito, "il default * vale per ops")

	// Cancellare: web torna al default.
	found, err := s.EliminaModalita("web", "admin")
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, policy.EsitoNega, s.Insieme(senzaEnv).Decidi(fuori).Esito)
	found, err = s.EliminaModalita("web", "admin")
	require.NoError(t, err)
	assert.False(t, found)

	// Una modalità sconosciuta scritta a mano vale registra, anche con
	// applica disponibile.
	require.NoError(t, db.Model(&model.PolicyTargetMode{}).Where("team = ?", "*").Update("mode", "boh").Error)
	require.NoError(t, s.Carica())
	assert.Equal(t, policy.ModalitaRegistra, s.Insieme(senzaEnv).Modalita("ops"))
	// Un ambito illeggibile scritto a mano si salta: restringe.
	require.NoError(t, db.Model(&model.PolicyRule{}).Where("team = ?", "web").Update("targets", "10.0.0.0/24,non valido").Error)
	require.NoError(t, s.Carica())
	require.Len(t, s.Insieme(senzaEnv).Regole(), 1)
	assert.Len(t, s.Insieme(senzaEnv).Regole()[0].Bersagli, 1)
}

// TestModalitaNonCaricate: se le regole del DB non si sono mai caricate le
// modalità non si conoscono: i nodi net:private dei team partono con la
// decisione in sola registrazione, che lo dice.
func TestModalitaNonCaricate(t *testing.T) {
	db := dbDiProva(t)
	s := NewStore(db)
	_, err := s.ImpostaModalita("web", "applica", "admin")
	require.NoError(t, err)
	require.NoError(t, db.Migrator().RenameTable("policy_target_modes", "via"))
	nuovo := NewStore(db)
	adesso := time.Now()
	nuovo.now = func() time.Time { return adesso }
	assert.Error(t, nuovo.Carica())
	d := nuovo.Insieme(senzaEnv).Decidi(privata)
	assert.Equal(t, policy.EsitoConsenti, d.Esito)
	assert.True(t, d.SoloRegistra)
	assert.Equal(t, "bersagli:web", d.Regola)
	assert.Equal(t, policy.RegolaCompatibilita, nuovo.Insieme(senzaEnv).Decidi(intrusivo).Regola, "non net:private")
	require.NoError(t, db.Migrator().RenameTable("via", "policy_target_modes"))
	adesso = adesso.Add(riprovaOgni)
	assert.Equal(t, policy.EsitoNega, nuovo.Insieme(senzaEnv).Decidi(privata).Esito, "caricate: applica senza ambiti")
}

// TestApplicaNonDisponibile: con l'interruttore spento (ApplicaDisponibile a
// false, com'era nel passo 6) "applica" non si sceglie
// (ErrApplicaNonDisponibile) e una riga "applica" o sconosciuta del DB vale
// "registra": il nodo fuori ambito parte, con la decisione che dice cosa
// avrebbe negato. Una riga sconosciuta vale "registra" anche acceso.
func TestApplicaNonDisponibile(t *testing.T) {
	require.True(t, ApplicaDisponibile, "acceso dal passo 6b, con gli ambiti a netguard")
	db := dbDiProva(t)
	s := NewStore(db)
	s.applica = false
	assert.False(t, s.AccettaApplica())
	assert.False(t, (*Store)(nil).AccettaApplica())
	_, err := s.ImpostaModalita("web", "applica", "admin")
	assert.ErrorIs(t, err, ErrApplicaNonDisponibile)
	assert.True(t, strings.HasPrefix(err.Error(), "applica non è disponibile in questa versione"), err.Error())
	_, err = s.ImpostaModalita("web", "registra", "admin")
	require.NoError(t, err)

	fuori := privata
	fuori.Bersagli = []string{"10.9.9.9"}
	for _, riga := range []string{"applica", "boh"} {
		require.NoError(t, db.Model(&model.PolicyTargetMode{}).Where("team = ?", "web").Update("mode", riga).Error)
		require.NoError(t, s.Carica())
		assert.Equal(t, policy.ModalitaRegistra, s.Insieme(senzaEnv).Modalita("web"), riga)
		d := s.Insieme(senzaEnv).Decidi(fuori)
		assert.Equal(t, policy.EsitoConsenti, d.Esito, riga)
		assert.True(t, d.SoloRegistra, riga)
	}
}
