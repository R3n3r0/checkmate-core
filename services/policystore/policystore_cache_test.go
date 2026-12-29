package policystore

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCRUDECache: dopo ogni scrittura locale le regole in memoria sono
// già quelle nuove; una regola disabilitata non conta.
func TestCRUDECache(t *testing.T) {
	s := NewStore(dbDiProva(t))
	require.NoError(t, s.Carica())
	assert.Equal(t, policy.EsitoConsenti, s.Insieme(senzaEnv).Decidi(intrusivo).Esito)

	v, err := s.Crea(Richiesta{Name: "niente invasivi", Description: "chiedi prima", Team: "*", Effects: []string{"intrusive"}}, "admin")
	require.NoError(t, err)
	d := s.Insieme(senzaEnv).Decidi(intrusivo)
	assert.Equal(t, policy.EsitoNega, d.Esito)
	assert.Equal(t, v.ID, d.Regola)
	assert.Equal(t, `la regola "niente invasivi" nega l'effetto intrusive: chiedi prima`, d.Motivo)

	_, found, err := s.Aggiorna(v.DBID, Richiesta{Name: "niente invasivi", Team: "*", Effects: []string{"intrusive"}, Enabled: falso()}, "bruno")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, policy.EsitoConsenti, s.Insieme(senzaEnv).Decidi(intrusivo).Esito, "disabilitata")
	// Senza enabled l'aggiornamento non la riabilita.
	agg, _, err := s.Aggiorna(v.DBID, Richiesta{Name: "solo agente", Team: "*", Effects: []string{"intrusive"}, Origins: []string{"agente"}}, "bruno")
	require.NoError(t, err)
	assert.False(t, agg.Enabled)
	assert.Equal(t, "admin", agg.CreatedBy)
	assert.Equal(t, "bruno", agg.UpdatedBy)
	_, _, err = s.Aggiorna(v.DBID, Richiesta{Name: "solo agente", Team: "*", Effects: []string{"intrusive"}, Origins: []string{"agente"}, Enabled: vero()}, "bruno")
	require.NoError(t, err)
	assert.Equal(t, policy.EsitoConsenti, s.Insieme(senzaEnv).Decidi(intrusivo).Esito, "lancio manuale")
	agente := intrusivo
	agente.Origine = policy.OrigineAgente
	assert.Equal(t, policy.EsitoNega, s.Insieme(senzaEnv).Decidi(agente).Esito)

	_, found, err = s.Aggiorna(9999, Richiesta{Name: "x", Team: "*", Effects: []string{"intrusive"}}, "bruno")
	require.NoError(t, err)
	assert.False(t, found)

	found, err = s.Elimina(v.DBID, "admin")
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, policy.EsitoConsenti, s.Insieme(senzaEnv).Decidi(agente).Esito)
	found, err = s.Elimina(v.DBID, "admin")
	require.NoError(t, err)
	assert.False(t, found)
}

// TestListaConEnv: prima le regole delle variabili, in sola lettura, poi
// quelle del DB; Insieme le unisce con le env prima a parità.
func TestListaConEnv(t *testing.T) {
	s := NewStore(dbDiProva(t))
	getenv := func(k string) string {
		if k == policy.EnvSegretiTeam {
			return "NETBOX_A@a"
		}
		return ""
	}
	v, err := s.Crea(Richiesta{Name: "netbox", Team: "*", Secrets: []string{"NETBOX_A"}, Enabled: falso()}, "admin")
	require.NoError(t, err)
	out, err := s.Lista(getenv)
	require.NoError(t, err)
	require.Len(t, out, 2)
	assert.Equal(t, "env:PLUGIN_SECRET_TEAMS:NETBOX_A", out[0].ID)
	assert.Equal(t, "env", out[0].Source)
	assert.True(t, out[0].ReadOnly)
	assert.Equal(t, []string{"a"}, out[0].ExceptTeams)
	assert.Equal(t, v.ID, out[1].ID)
	assert.False(t, out[1].Enabled)

	_, _, err = s.Aggiorna(v.DBID, Richiesta{Name: "netbox", Team: "*", Secrets: []string{"NETBOX_A"}, Enabled: vero()}, "admin")
	require.NoError(t, err)
	d := s.Insieme(getenv).Decidi(policy.Richiesta{WorkflowTeam: "b", Segreti: []string{"NETBOX_A"}})
	assert.Equal(t, "env:PLUGIN_SECRET_TEAMS:NETBOX_A", d.Regola)
	assert.Contains(t, d.Motivo, "PLUGIN_SECRET_TEAMS")
}

// TestAltraIstanza: una scrittura di un'altra istanza si vede al
// controllo successivo, non prima; senza versione nuova non si ricarica.
func TestAltraIstanza(t *testing.T) {
	db := dbDiProva(t)
	a, b := NewStore(db), NewStore(db)
	require.NoError(t, a.Carica())
	require.NoError(t, b.Carica())
	v, err := a.Crea(Richiesta{Name: "r", Team: "*", Effects: []string{"intrusive"}}, "admin")
	require.NoError(t, err)
	assert.Equal(t, policy.EsitoConsenti, b.Insieme(senzaEnv).Decidi(intrusivo).Esito, "b non ha ancora controllato")
	b.Controlla()
	assert.Equal(t, policy.EsitoNega, b.Insieme(senzaEnv).Decidi(intrusivo).Esito)

	// Una riga cambiata senza versione (fuori dallo store) non si vede: il
	// controllo legge solo la versione.
	require.NoError(t, db.Model(&model.PolicyRule{}).Where("id = ?", v.DBID).Update("enabled", false).Error)
	b.Controlla()
	assert.Equal(t, policy.EsitoNega, b.Insieme(senzaEnv).Decidi(intrusivo).Esito)
	// La cancellazione da a cambia la versione.
	_, err = a.Elimina(v.DBID, "admin")
	require.NoError(t, err)
	b.Controlla()
	assert.Equal(t, policy.EsitoConsenti, b.Insieme(senzaEnv).Decidi(intrusivo).Esito)
}

// TestDBCheNonRisponde: al ricaricamento fallito restano le ultime regole;
// all'avvio fallito non ce ne sono, e la prima decisione dopo che il DB
// torna le carica.
func TestDBCheNonRisponde(t *testing.T) {
	db := dbDiProva(t)
	s := NewStore(db)
	_, err := s.Crea(Richiesta{Name: "r", Team: "*", Effects: []string{"intrusive"}}, "admin")
	require.NoError(t, err)
	require.NoError(t, s.Carica())
	require.NoError(t, db.Migrator().RenameTable("settings", "settings_via"))
	s.Controlla()
	assert.Equal(t, policy.EsitoNega, s.Insieme(senzaEnv).Decidi(intrusivo).Esito, "si tengono le ultime")

	nuovo := NewStore(db)
	adesso := time.Now()
	nuovo.now = func() time.Time { return adesso }
	assert.Error(t, nuovo.Carica())
	assert.False(t, nuovo.Caricate())
	assert.Equal(t, policy.EsitoConsenti, nuovo.Insieme(senzaEnv).Decidi(intrusivo).Esito, "senza regole del DB")
	require.NoError(t, db.Migrator().RenameTable("settings_via", "settings"))
	// Entro il secondo non riprova.
	assert.Equal(t, policy.EsitoConsenti, nuovo.Insieme(senzaEnv).Decidi(intrusivo).Esito)
	adesso = adesso.Add(riprovaOgni)
	assert.Equal(t, policy.EsitoNega, nuovo.Insieme(senzaEnv).Decidi(intrusivo).Esito)
	assert.True(t, nuovo.Caricate())
}

// TestConcorrenza: decisioni, scritture e controlli insieme (go test -race).
func TestConcorrenza(t *testing.T) {
	s := NewStore(dbDiProva(t))
	require.NoError(t, s.Carica())
	ferma := s.Avvia(time.Millisecond)
	defer ferma()
	var wg sync.WaitGroup
	for k := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				_ = s.Insieme(senzaEnv).Decidi(intrusivo)
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 5 {
				_, _ = s.Crea(Richiesta{Name: fmt.Sprintf("r%d-%d", k, j), Team: "*", Origins: []string{"agente"}}, "admin")
			}
		}()
	}
	wg.Wait()
	ferma()
	ferma()
}

func TestStoreNil(t *testing.T) {
	var s *Store
	getenv := func(k string) string {
		if k == policy.EnvSegretiTeam {
			return "S@a"
		}
		return ""
	}
	d := policy.RegoleDa(s, getenv).Decidi(policy.Richiesta{WorkflowTeam: "b", Segreti: []string{"S"}})
	assert.Equal(t, "env:PLUGIN_SECRET_TEAMS:S", d.Regola)
	assert.False(t, s.Caricate())
}
