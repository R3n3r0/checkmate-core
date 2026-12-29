package agent

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/flow"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// runnerFinto è un plugin nel registry vero, con le uscite decise dal test.
type runnerFinto struct {
	m  plugincontract.Manifest
	mu *sync.Mutex
	fn func() (plugincontract.Output, error)
}

func (r *runnerFinto) Manifest() plugincontract.Manifest { return r.m }
func (r *runnerFinto) Runtime() pluginhost.Runtime       { return pluginhost.RuntimeSubprocess }
func (r *runnerFinto) Close() error                      { return nil }
func (r *runnerFinto) Execute(context.Context, plugincontract.Input) (plugincontract.Output, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fn()
}

// La regola di proprietà dei finding, contro il findings.Store vero (SQLite)
// e l'engine vero: l'agente emette su findings, e quindi l'host può risolvere
// i finding che non riporta più, solo quando ogni strumento ammesso ha
// guardato ogni destinazione. Altrimenti i finding escono su agent_findings e
// nulla viene risolto.
func TestProprietaFinding(t *testing.T) {
	logger.InitLogger()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "agent.db")), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.Workflow{}, &model.Node{}, &model.Edge{}, &model.WorkflowRun{},
		&model.NodeRun{}, &model.Finding{}, &model.FindingEvent{}))

	fA := plugincontract.Finding{Asset: "example.com", Kind: "tls-certificate", Key: "expiry", Severity: "medium", Title: "Certificato in scadenza"}
	fB := plugincontract.Finding{Asset: "https://example.com", Kind: "http-header", Key: "strict-transport-security", Severity: "low", Title: "HSTS mancante"}

	var mu sync.Mutex
	var tlsFindings, hdrFindings []plugincontract.Finding
	var hdrFail bool
	reg := pluginhost.NewRegistry()
	_, err = reg.Register(&runnerFinto{m: manifestFinti[idTLS], mu: &mu, fn: func() (plugincontract.Output, error) {
		return findingOut(tlsFindings...), nil
	}})
	require.NoError(t, err)
	_, err = reg.Register(&runnerFinto{m: manifestFinti[idHeaders], mu: &mu, fn: func() (plugincontract.Output, error) {
		if hdrFail {
			return plugincontract.Output{}, errors.New("connessione rifiutata")
		}
		return findingOut(hdrFindings...), nil
	}})
	require.NoError(t, err)

	ag := New(reg)
	svc := flow.NewService(db, ag)
	wf, err := svc.Create(&dto.WorkflowCreateRequest{Name: "agente", Nodes: []dto.NodeCreateDTO{
		{Key: "a", Name: "agente", PluginID: ID, Config: cfgJSON(t, cfgBase(idTLS, idHeaders))},
	}})
	require.NoError(t, err)

	tutti := []passoCopione{
		chiamaTool([2]string{toolTLS, `{"host":"example.com"}`}),
		chiamaTool([2]string{toolHeaders, `{"url":"https://example.com"}`}),
		risposta("fatto"),
	}
	soloTLS := []passoCopione{chiamaTool([2]string{toolTLS, `{"host":"example.com"}`}), risposta("fatto")}

	esegui := func(passi []passoCopione, tls, hdr []plugincontract.Finding, fallisce bool) Traccia {
		t.Helper()
		mu.Lock()
		tlsFindings, hdrFindings, hdrFail = tls, hdr, fallisce
		mu.Unlock()
		ag.NuovoModello = fabbrica(&copione{passi: passi})
		run, err := svc.Run(context.Background(), wf.ID)
		require.NoError(t, err)
		require.Equal(t, model.RunSuccess, run.Status, run.Error)
		require.Len(t, run.NodeRuns, 1)
		var out plugincontract.Output
		require.NoError(t, json.Unmarshal(run.NodeRuns[0].Output, &out))
		return traccia(t, out)
	}
	stato := func(f plugincontract.Finding) model.FindingStatus {
		t.Helper()
		var row model.Finding
		require.NoError(t, db.Where("workflow_id = ? AND finding_key = ?", wf.ID, f.Key).First(&row).Error)
		return row.Status
	}
	var quanti int64

	// 1. Copertura completa: i due finding entrano aperti.
	tr := esegui(tutti, []plugincontract.Finding{fA}, []plugincontract.Finding{fB}, false)
	assert.True(t, tr.Coverage.Complete)
	assert.Equal(t, plugincontract.FindingsPort, tr.FindingPort)
	assert.Equal(t, model.FindingOpen, stato(fA))
	assert.Equal(t, model.FindingOpen, stato(fB))

	// 2. L'agente chiama solo tls-check: B non è stato guardato. Con
	// l'uscita findings l'host lo risolverebbe; con agent_findings resta
	// aperto, e nemmeno A (riportato) viene toccato.
	tr = esegui(soloTLS, []plugincontract.Finding{fA}, nil, false)
	assert.False(t, tr.Coverage.Complete)
	assert.Equal(t, []string{idHeaders + " → example.com"}, tr.Coverage.Missing)
	assert.Equal(t, PortAgentFindings, tr.FindingPort)
	assert.Equal(t, model.FindingOpen, stato(fA))
	assert.Equal(t, model.FindingOpen, stato(fB), "un finding di uno strumento non chiamato non si risolve")

	// 3. Copertura completa e A sparito: A si risolve, B resta.
	tr = esegui(tutti, nil, []plugincontract.Finding{fB}, false)
	assert.True(t, tr.Coverage.Complete)
	assert.Equal(t, model.FindingResolved, stato(fA))
	assert.Equal(t, model.FindingOpen, stato(fB))

	// 4. Entrambi chiamati ma http-headers fallisce: non ha guardato, B
	// resta aperto anche se nessuno lo riporta.
	tr = esegui(tutti, nil, nil, true)
	assert.False(t, tr.Coverage.Complete)
	assert.Equal(t, EsitoErrore, tr.Steps[1].Status)
	assert.Equal(t, model.FindingOpen, stato(fB))

	// Alla fine resta aperto il solo B.
	db.Model(&model.Finding{}).Where("workflow_id = ? AND status = ?", wf.ID, model.FindingOpen).Count(&quanti)
	assert.Equal(t, int64(1), quanti)
}
