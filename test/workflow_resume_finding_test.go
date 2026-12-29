package test

import (
	"fmt"
	"net/http"
	"sort"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/flow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// Un run rimasto RUNNING (il server si è spento a metà) all'avvio diventa
// FAILED con il motivo, e si riprende riusando ciò che aveva salvato.
func TestRipresaDopoRiavvio(t *testing.T) {
	p := &pianoRipresa{}
	router, db := setupRipresa(t, p)
	wf := creaGrafoRipresa(t, router, db, "rs-riavvio")

	// Lo stato che lascia un processo ucciso dopo la sorgente: il run in
	// corso e l'avanzamento della sorgente.
	var full model.Workflow
	require.NoError(t, db.Preload("Nodes").Preload("Edges").First(&full, wf.ID).Error)
	run := model.WorkflowRun{WorkflowID: wf.ID, Status: model.RunRunning, GraphHash: flow.ImprontaGrafo(full)}
	require.NoError(t, db.Create(&run).Error)
	require.NoError(t, db.Create(&model.NodeRun{
		RunID: run.ID, NodeID: wf.Nodes[0].ID, Status: model.RunSuccess,
		Output: `{"data":{"out":"rs-src","findings":[]}}`,
	}).Error)

	// Riavvio.
	router2, _ := setupRipresa(t, p)
	var dopo model.WorkflowRun
	require.NoError(t, db.First(&dopo, run.ID).Error)
	assert.Equal(t, model.RunFailed, dopo.Status)
	assert.Equal(t, flow.MotivoRiavvio, dopo.Error)

	code, ripreso, body := eseguiRun(t, router2, fmt.Sprintf("/api/runs/%d/resume", run.ID))
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, model.RunSuccess, ripreso.Status)
	assert.Equal(t, map[string]bool{"sorgente": true, "fragile": false, "dopo": false}, riusati(wf, ripreso))
	assert.Equal(t, 0, p.quante("rs-src"), "la sorgente era già completata prima del riavvio")
}

// Un'uscita riusata non risolve mai i finding: la sorgente riusata non li
// riporta più, ma non è stata rieseguita, quindi i suoi restano aperti.
// Il nodo rieseguito invece risolve i suoi.
func TestRipresaNonRisolveConUsciteRiusate(t *testing.T) {
	p := &pianoRipresa{}
	router, db := setupRipresa(t, p)
	wf := creaGrafoRipresa(t, router, db, "rs-finding")

	f1 := fnd("10.9.0.1", "src-1", plugincontract.SeverityHigh, "dalla sorgente")
	f2 := fnd("10.9.0.2", "fragile-1", plugincontract.SeverityMedium, "dal nodo fragile")
	p.set(false, []plugincontract.Finding{f1}, []plugincontract.Finding{f2})
	_, run1, _ := eseguiRun(t, router, fmt.Sprintf("/api/workflows/%d/run", wf.ID))
	require.Equal(t, model.RunSuccess, run1.Status)

	aperti := func() []string {
		page := listFindings(t, router, fmt.Sprintf("workflow_id=%d&status=open", wf.ID))
		var keys []string
		for _, f := range page.Items {
			keys = append(keys, f.Key)
		}
		sort.Strings(keys)
		return keys
	}
	require.Equal(t, []string{"fragile-1", "src-1"}, aperti())

	// La sorgente non vede più f1, ma il run fallisce: niente si risolve.
	p.set(true, nil, nil)
	_, run2, _ := eseguiRun(t, router, fmt.Sprintf("/api/workflows/%d/run", wf.ID))
	require.Equal(t, model.RunFailed, run2.Status)
	require.Equal(t, []string{"fragile-1", "src-1"}, aperti())

	// La ripresa riesce: il nodo fragile, rieseguito, non vede più f2 e lo
	// risolve; f1 resta aperto perché la sorgente è riusata, non ricontrollata.
	p.set(false, nil, nil)
	code, ripreso, body := eseguiRun(t, router, fmt.Sprintf("/api/runs/%d/resume", run2.ID))
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, model.RunSuccess, ripreso.Status)
	assert.True(t, riusati(wf, ripreso)["sorgente"])
	assert.Equal(t, []string{"src-1"}, aperti())

	// Un run normale riuscito, con la sorgente eseguita davvero, lo risolve.
	_, run4, _ := eseguiRun(t, router, fmt.Sprintf("/api/workflows/%d/run", wf.ID))
	require.Equal(t, model.RunSuccess, run4.Status)
	assert.Empty(t, aperti())
}

// Un'uscita riusata conta come vista: un finding che riporta resta aperto
// e, se il run ripreso non li aveva salvati (interrotto), viene salvato ora.
func TestRipresaUsciteRiusateContanoComeViste(t *testing.T) {
	p := &pianoRipresa{}
	router, db := setupRipresa(t, p)
	wf := creaGrafoRipresa(t, router, db, "rs-viste")

	f1 := fnd("10.9.1.1", "src-viste", plugincontract.SeverityHigh, "dalla sorgente")
	p.set(true, []plugincontract.Finding{f1}, nil)
	_, primo, _ := eseguiRun(t, router, fmt.Sprintf("/api/workflows/%d/run", wf.ID))
	require.Equal(t, model.RunFailed, primo.Status)

	p.set(false, nil, nil)
	code, ripreso, body := eseguiRun(t, router, fmt.Sprintf("/api/runs/%d/resume", primo.ID))
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, model.RunSuccess, ripreso.Status)
	page := listFindings(t, router, fmt.Sprintf("workflow_id=%d&status=open", wf.ID))
	require.Len(t, page.Items, 1)
	assert.Equal(t, "src-viste", page.Items[0].Key)
}

// Durante un run gli esiti dei nodi conclusi sono già salvati: è ciò che
// un riavvio lascia da riprendere. A fine run i NodeRun sono nell'ordine
// topologico.
func TestRunSalvaLAvanzamento(t *testing.T) {
	p := &pianoRipresa{ferma: make(chan struct{}), arrivato: make(chan struct{}, 1)}
	router, db := setupRipresa(t, p)
	wf := creaGrafoRipresa(t, router, db, "rs-avanzamento")

	fatto := make(chan int, 1)
	go func() {
		w := call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, nil)
		fatto <- w.Code
	}()
	<-p.arrivato

	var run model.WorkflowRun
	require.NoError(t, db.Where("workflow_id = ?", wf.ID).Preload("NodeRuns").First(&run).Error)
	assert.Equal(t, model.RunRunning, run.Status)
	stati := map[uint]model.RunStatus{}
	for _, nr := range run.NodeRuns {
		stati[nr.NodeID] = nr.Status
	}
	assert.Equal(t, map[uint]model.RunStatus{wf.Nodes[0].ID: model.RunSuccess, wf.Nodes[1].ID: model.RunSuccess}, stati,
		"sorgente e fragile sono concluse e salvate, dopo è in corso")

	close(p.ferma)
	require.Equal(t, http.StatusOK, <-fatto)
	var finale model.WorkflowRun
	require.NoError(t, db.Preload("NodeRuns", func(db *gorm.DB) *gorm.DB { return db.Order("id") }).First(&finale, run.ID).Error)
	assert.Equal(t, model.RunSuccess, finale.Status)
	require.Len(t, finale.NodeRuns, 3)
	for i, nr := range finale.NodeRuns {
		assert.Equal(t, wf.Nodes[i].ID, nr.NodeID, "NodeRun in ordine topologico")
	}
}
