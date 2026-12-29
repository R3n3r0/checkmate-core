package backup

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRoundTrip: export, ripristino in un database vuoto, export di nuovo: le
// righe devono coincidere una per una.
func TestRoundTrip(t *testing.T) {
	src := nuovoDB(t, "src.db")
	popola(t, src)
	b := esportaInMemoria(t, src, Opzioni{Run: true, Audit: true})

	testa, prima := righe(t, b)
	assert.Equal(t, Formato, testa.Formato)
	assert.Equal(t, Versione, testa.Versione)
	assert.Equal(t, "sqlite", testa.Dialetto)
	assert.True(t, testa.Run)
	assert.True(t, testa.Audit)
	assert.Equal(t, []string{"services", "hosts", "port_enables", "workflows", "workflow_revisions", "nodes", "edges", "triggers",
		"plugin_state", "relations", "installed_plugins", "workflow_runs", "node_runs", "approvals", "findings", "finding_events", "finding_triage_events", "finding_comments", "asset_meta", "users", "api_keys", "policy_rules", "policy_target_modes", "engagements", "vettore_docs", "settings", "audit_events"}, testa.Tabelle)
	for _, r := range prima {
		assert.NotContains(t, r, `"sessions"`, "le sessioni non vanno mai nel backup")
		assert.NotContains(t, r, strings.Repeat("b", 64), "il token di sessione non va mai nel backup")
	}
	assert.Contains(t, prima[len(prima)-1], `"end":true`)

	dst := nuovoDB(t, "dst.db")
	rie, err := Ripristina(context.Background(), dst, bytes.NewReader(b), OpzioniRipristino{})
	require.NoError(t, err)
	assert.EqualValues(t, 2, rie.Righe["hosts"])
	assert.EqualValues(t, 2, rie.Righe["workflow_runs"])

	_, dopo := righe(t, esportaInMemoria(t, dst, Opzioni{Run: true, Audit: true}))
	assert.Equal(t, prima, dopo, "il database ripristinato deve esportare le stesse righe")

	// Controlli puntuali sui casi delicati.
	var wf model.Workflow
	require.NoError(t, dst.First(&wf).Error)
	assert.False(t, wf.Enabled, "Enabled=false non deve diventare il default true")
	var tr model.Trigger
	require.NoError(t, dst.First(&tr).Error)
	assert.False(t, tr.Enabled)
	assert.Equal(t, "persona:sub=s%3B1;email=anna@example.com", tr.CreatedBy)
	assert.EqualValues(t, 1, conta(t, dst, &model.Host{})-func() int64 {
		var n int64
		dst.Model(&model.Host{}).Count(&n)
		return n
	}(), "l'host cancellato resta cancellato")
	var ripresa model.WorkflowRun
	require.NoError(t, dst.Where("resumed_from IS NOT NULL").First(&ripresa).Error)
	require.NotNil(t, ripresa.ResumedFrom)
	var f model.Finding
	require.NoError(t, dst.First(&f).Error)
	require.NotNil(t, f.ResolvedAt)
	assert.Equal(t, "riga\nnuova", f.Detail)
	assert.Equal(t, "SSH «esposto»", f.Title)
	var s model.Setting
	require.NoError(t, dst.First(&s, "name = ?", "llm").Error)
	assert.Equal(t, `{"api_key_enc":"v1:cifrato"}`, s.Value, "i segreti restano cifrati com'erano")
	assert.Zero(t, conta(t, dst, &model.Session{}))

	// Gli ID nuovi ripartono dopo quelli ripristinati.
	nuovo := model.Host{IP: "10.0.0.9", Alias: "nuovo"}
	require.NoError(t, dst.Create(&nuovo).Error)
	assert.Greater(t, nuovo.ID, uint(2))
}

// TestTabelleFacoltative: senza --runs e --audit quelle tabelle non ci sono,
// e il ripristino va comunque a buon fine.
func TestTabelleFacoltative(t *testing.T) {
	src := nuovoDB(t, "src.db")
	popola(t, src)
	b := esportaInMemoria(t, src, Opzioni{})
	testa, rr := righe(t, b)
	assert.NotContains(t, testa.Tabelle, "workflow_runs")
	assert.NotContains(t, testa.Tabelle, "node_runs")
	assert.NotContains(t, testa.Tabelle, "audit_events")
	for _, r := range rr {
		assert.NotContains(t, r, `"table":"workflow_runs"`)
		assert.NotContains(t, r, `"table":"audit_events"`)
	}

	dst := nuovoDB(t, "dst.db")
	_, err := Ripristina(context.Background(), dst, bytes.NewReader(b), OpzioniRipristino{})
	require.NoError(t, err)
	assert.Zero(t, conta(t, dst, &model.WorkflowRun{}))
	assert.EqualValues(t, 1, conta(t, dst, &model.Finding{}))
}

// TestNonVuoto: il ripristino rifiuta un database con dei dati, tranne il
// catalogo dei servizi del seed; --force li sostituisce e chiude le sessioni.
func TestNonVuoto(t *testing.T) {
	src := nuovoDB(t, "src.db")
	popola(t, src)
	b := esportaInMemoria(t, src, Opzioni{Run: true})

	// Solo il seed dei servizi: si ripristina senza --force.
	dst := nuovoDB(t, "dst.db")
	require.NoError(t, Migrate(dst))
	require.NoError(t, dst.Create(&model.Service{Name: "HTTP", Regex: `^HTTP`}).Error)
	_, err := Ripristina(context.Background(), dst, bytes.NewReader(b), OpzioniRipristino{})
	require.NoError(t, err)
	var nomi []string
	dst.Model(&model.Service{}).Pluck("name", &nomi)
	assert.Equal(t, []string{"SSH"}, nomi, "il catalogo è quello del backup")

	// Ora ha dei dati: senza --force no, e non cambia nulla.
	require.NoError(t, dst.Create(&model.Session{TokenHash: strings.Repeat("c", 64), UserID: 1, Subject: "s1",
		Role: model.RoleAdmin, CreatedAt: time.Now(), ExpiresAt: time.Now(), LastSeen: time.Now()}).Error)
	require.NoError(t, dst.Create(&model.AuditEvent{At: time.Now(), Method: "DELETE", Path: "/api/hosts/1", Status: 204, Role: "admin"}).Error)
	_, err = Ripristina(context.Background(), dst, bytes.NewReader(b), OpzioniRipristino{})
	require.ErrorIs(t, err, ErrNonVuoto)
	assert.Contains(t, err.Error(), "hosts (2)")
	assert.NotContains(t, err.Error(), "audit_events", "il backup non ha l'audit: l'audit del database non conta")

	_, err = Ripristina(context.Background(), dst, bytes.NewReader(b), OpzioniRipristino{Forza: true})
	require.NoError(t, err)
	assert.EqualValues(t, 2, conta(t, dst, &model.Host{}))
	assert.EqualValues(t, 2, conta(t, dst, &model.WorkflowRun{}))
	assert.Zero(t, conta(t, dst, &model.Session{}), "--force chiude le sessioni")
	assert.EqualValues(t, 1, conta(t, dst, &model.AuditEvent{}), "un backup senza audit non cancella l'audit log")
}
