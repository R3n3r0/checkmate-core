package policystore

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"
)

// TestRegolaApprovazione: l'esito "approvazione" si accetta con la forma di
// una "nega" (condizioni, finestre, team, except_teams, include_shared),
// arriva alla decisione, e una "nega" che si applica vince.
func TestRegolaApprovazione(t *testing.T) {
	db := dbDiProva(t)
	s := NewStore(db)
	require.NoError(t, s.Carica())

	v, err := s.Crea(Richiesta{
		Name: "rete-interna", Description: "serve il change", Team: "*", ExceptTeams: []string{"ops"},
		Effects: []string{"net:private"}, Origins: []string{"api", "agente"}, IncludeShared: true,
		Windows: []string{"lun-ven 08:00-19:00 UTC"}, OutsideWindows: true, Outcome: " approvazione ",
	}, "admin")
	require.NoError(t, err)
	assert.Equal(t, "approvazione", v.Outcome)
	assert.Equal(t, []string{"ops"}, v.ExceptTeams)
	assert.Equal(t, []string{"api", "agente"}, v.Origins)
	assert.Equal(t, []string{"lun-ven 08:00-19:00 UTC"}, v.Windows)
	var riga model.PolicyRule
	require.NoError(t, db.First(&riga, v.DBID).Error)
	assert.Equal(t, "approvazione", riga.Outcome)

	r := policy.Richiesta{WorkflowTeam: "web", Effetti: []string{"net:public", "net:private"}, Origine: policy.OrigineAPI,
		Quando: time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)} // sabato: fuori dalle finestre
	d := s.Insieme(senzaEnv).Decidi(r)
	assert.Equal(t, policy.EsitoApprovazione, d.Esito)
	assert.Equal(t, v.ID, d.Regola)
	assert.Equal(t, `la regola "rete-interna" chiede un'approvazione per l'effetto net:private (fuori dalle finestre lun-ven 08:00-19:00 UTC): serve il change`, d.Motivo)

	// I workflow comuni, con include_shared; non il team escluso.
	comune := r
	comune.WorkflowTeam = ""
	assert.Equal(t, policy.EsitoApprovazione, s.Insieme(senzaEnv).Decidi(comune).Esito)
	ops := r
	ops.WorkflowTeam = "ops"
	assert.Equal(t, policy.EsitoConsenti, s.Insieme(senzaEnv).Decidi(ops).Esito)

	// Una "nega" che si applica vince sull'approvazione.
	_, err = s.Crea(Richiesta{Name: "niente-api", Team: "web", Effects: []string{"net:public"}, Origins: []string{"api"}}, "admin")
	require.NoError(t, err)
	d = s.Insieme(senzaEnv).Decidi(r)
	assert.Equal(t, policy.EsitoNega, d.Esito)

	// Da approvazione a nega con un aggiornamento, e ritorno.
	_, ok, err := s.Aggiorna(v.DBID, Richiesta{Name: "rete-interna", Team: "*", Effects: []string{"net:private"}, Outcome: "nega"}, "admin")
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, db.First(&riga, v.DBID).Error)
	assert.Equal(t, "nega", riga.Outcome)
}
