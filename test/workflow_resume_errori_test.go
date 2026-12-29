package test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// La ripresa riesegue solo il nodo fallito e ciò che sta a valle: la
// sorgente, riuscita, viene riusata.
func TestRipresaDopoUnErrore(t *testing.T) {
	p := &pianoRipresa{}
	router, db := setupRipresa(t, p)
	wf := creaGrafoRipresa(t, router, db, "rs-errore")

	p.set(true, nil, nil)
	code, primo, body := eseguiRun(t, router, fmt.Sprintf("/api/workflows/%d/run", wf.ID))
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, model.RunFailed, primo.Status)

	p.set(false, nil, nil)
	code, ripreso, body := eseguiRun(t, router, fmt.Sprintf("/api/runs/%d/resume", primo.ID))
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, model.RunSuccess, ripreso.Status)
	require.NotNil(t, ripreso.ResumedFrom)
	assert.Equal(t, primo.ID, *ripreso.ResumedFrom)
	assert.NotEqual(t, primo.ID, ripreso.ID, "la ripresa è un run nuovo")
	assert.Equal(t, map[string]bool{"sorgente": true, "fragile": false, "dopo": false}, riusati(wf, ripreso))
	assert.Equal(t, 1, p.quante("rs-src"), "la sorgente non va rieseguita")
	assert.Equal(t, 2, p.quante("rs-fragile"))
	assert.Equal(t, 1, p.quante("rs-dopo"))

	// Il dettaglio e lo storico portano il legame con il run ripreso.
	w := call(router, http.MethodGet, fmt.Sprintf("/api/runs/%d", ripreso.ID), nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var dettaglio dto.RunResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &dettaglio))
	assert.Equal(t, riusati(wf, ripreso), riusati(wf, dettaglio))
	w = call(router, http.MethodGet, fmt.Sprintf("/api/workflows/%d/runs", wf.ID), nil, nil)
	var storia []dto.RunSummary
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &storia))
	require.Len(t, storia, 2)
	require.NotNil(t, storia[0].ResumedFrom)
	assert.Equal(t, primo.ID, *storia[0].ResumedFrom)

	// Un run riuscito non si riprende; un run che non esiste nemmeno.
	code, _, body = eseguiRun(t, router, fmt.Sprintf("/api/runs/%d/resume", ripreso.ID))
	assert.Equal(t, http.StatusConflict, code, body)
	code, _, _ = eseguiRun(t, router, "/api/runs/999999999/resume")
	assert.Equal(t, http.StatusNotFound, code)
}

// Se il grafo è cambiato dopo il run, la ripresa è rifiutata con 409.
func TestRipresaGrafoCambiato(t *testing.T) {
	p := &pianoRipresa{}
	router, db := setupRipresa(t, p)
	wf := creaGrafoRipresa(t, router, db, "rs-grafo")

	p.set(true, nil, nil)
	_, primo, _ := eseguiRun(t, router, fmt.Sprintf("/api/workflows/%d/run", wf.ID))
	require.Equal(t, model.RunFailed, primo.Status)

	// Spostare un nodo o rinominarlo non cambia il grafo.
	nodi := []dto.NodeCreateDTO{
		{ID: wf.Nodes[0].ID, Key: "s", Name: "sorgente rinominata", PluginID: "rs-src@so", PosX: 300},
		{ID: wf.Nodes[1].ID, Key: "f", Name: "fragile", PluginID: "rs-fragile@so", Config: json.RawMessage(`{ "porte" : "web" }`)},
		{ID: wf.Nodes[2].ID, Key: "d", Name: "dopo", PluginID: "rs-dopo@so"},
	}
	archi := []dto.EdgeCreateDTO{
		{FromKey: "s", FromPort: "out", ToKey: "f", ToPort: "in"},
		{FromKey: "f", FromPort: "out", ToKey: "d", ToPort: "in"},
	}
	w := call(router, http.MethodPut, fmt.Sprintf("/api/workflows/%d", wf.ID), dto.WorkflowUpdateRequest{Name: "rs-grafo", Nodes: nodi, Edges: archi}, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	p.set(true, nil, nil)
	code, secondo, body := eseguiRun(t, router, fmt.Sprintf("/api/runs/%d/resume", primo.ID))
	require.Equal(t, http.StatusOK, code, "nome e posizione non contano: %s", body)
	require.Equal(t, model.RunFailed, secondo.Status)

	// La config sì.
	nodi[1].Config = json.RawMessage(`{"porte":"top20"}`)
	w = call(router, http.MethodPut, fmt.Sprintf("/api/workflows/%d", wf.ID), dto.WorkflowUpdateRequest{Name: "rs-grafo", Nodes: nodi, Edges: archi}, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	p.set(false, nil, nil)
	code, _, body = eseguiRun(t, router, fmt.Sprintf("/api/runs/%d/resume", secondo.ID))
	assert.Equal(t, http.StatusConflict, code)
	assert.Contains(t, body, "il workflow è cambiato")
	assert.Equal(t, 1, p.quante("rs-src"), "una ripresa rifiutata non esegue nulla")
}
