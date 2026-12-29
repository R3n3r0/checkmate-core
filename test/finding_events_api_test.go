package test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findingevents"
	"go-va-continous-scanner/services/flow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFindingEventsAPI: finding-events@builtin gira dopo che i finding del
// run sono registrati, emette solo le porte con qualcosa (un notify
// collegato a resolved non parte se non si è risolto nulla), arricchisce i
// finding con owner, tags e criticality dell'host, e la registrazione di
// fine run non duplica gli eventi nello storico.
func TestFindingEventsAPI(t *testing.T) {
	scan := &scanFinti{}
	sink := &ricevitore{}
	router, db, registry := setupEventiRouter(t, scan, sink)
	db.Exec("DELETE FROM finding_events")
	db.Exec("DELETE FROM findings")
	db.Exec("DELETE FROM asset_meta")
	require.NoError(t, db.Create(&model.AssetMeta{Host: "10.8.0.1", Owner: "team-web", Tags: ",dmz,pci,",
		Criticality: "high", CriticalityRank: 3}).Error)
	t.Cleanup(func() { db.Exec("DELETE FROM asset_meta") })

	// Il nodo compare fra i plugin e rifiuta una config sbagliata.
	w := call(router, http.MethodGet, "/api/plugins", nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"id":"`+findingevents.ID+`"`)
	w = call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
		Name:  "eventi-sbagliato",
		Nodes: []dto.NodeCreateDTO{{Key: "e", Name: "eventi", PluginID: findingevents.ID, Config: json.RawMessage(`{"min_severity":"urgente"}`)}},
	}, nil)
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	// scan → eventi; eventi.new → nuovi, eventi.resolved → risolti,
	// eventi.events → tutti.
	wf := creaWorkflow(t, router, nil, dto.WorkflowCreateRequest{
		Name: "eventi",
		Nodes: []dto.NodeCreateDTO{
			{Key: "s", Name: "scan", PluginID: "fd-scan@so"},
			{Key: "e", Name: "eventi", PluginID: findingevents.ID},
			{Key: "n", Name: "nuovi", PluginID: "fd-sink@so"},
			{Key: "r", Name: "risolti", PluginID: "fd-sink@so"},
		},
		Edges: []dto.EdgeCreateDTO{
			{FromKey: "s", FromPort: "findings", ToKey: "e", ToPort: "findings"},
			{FromKey: "e", FromPort: "new", ToKey: "n", ToPort: "findings"},
			{FromKey: "e", FromPort: "resolved", ToKey: "r", ToPort: "findings"},
		},
	})
	t.Cleanup(func() { _ = flow.NewService(db, registry).Delete(wf.ID) })
	nodo := map[string]uint{}
	for _, n := range wf.Nodes {
		nodo[n.Name] = n.ID
	}
	stato := func(r dto.RunResponse, nome string) model.RunStatus {
		for _, nr := range r.NodeRuns {
			if nr.NodeID == nodo[nome] {
				return nr.Status
			}
		}
		return ""
	}
	eventiDi := func(key string) []model.FindingEventType {
		var f model.Finding
		require.NoError(t, db.Where("workflow_id = ? AND finding_key = ?", wf.ID, key).First(&f).Error)
		var evs []model.FindingEvent
		db.Where("finding_id = ?", f.ID).Order("id").Find(&evs)
		out := []model.FindingEventType{}
		for _, e := range evs {
			out = append(out, e.Type)
		}
		return out
	}

	// Run 1: due finding nuovi. resolved non c'è: il ramo dei risolti salta.
	scan.set(false,
		fnd("10.8.0.1", "tcp/23", plugincontract.SeverityCritical, "Telnet esposto"),
		fnd("10.8.0.2", "tcp/80", plugincontract.SeverityHigh, "HTTP in chiaro"),
	)
	r := eseguiWorkflow(t, router, nil, wf.ID)
	require.Equal(t, model.RunSuccess, r.Status, r.Error)
	assert.Equal(t, model.RunSuccess, stato(r, "nuovi"))
	assert.Equal(t, model.RunSkipped, stato(r, "risolti"))
	visti := sink.prendi()
	require.Len(t, visti, 1)
	require.Len(t, visti[0], 2)
	telnet := visti[0][0]
	assert.Equal(t, "new", telnet["event"])
	assert.Equal(t, "tcp/23", telnet["key"])
	assert.Equal(t, "team-web", telnet["owner"])
	assert.Equal(t, "high", telnet["criticality"])
	assert.Equal(t, []any{"dmz", "pci"}, telnet["tags"])
	assert.Equal(t, plugincontract.Finding{Asset: "10.8.0.1", Kind: "open-port", Key: "tcp/23"}.Fingerprint(), telnet["fingerprint"])
	assert.Equal(t, "", visti[0][1]["owner"], "host senza metadati: owner vuoto ma presente")

	// Run 2: l'HTTP è corretto. Solo il ramo dei risolti parte.
	scan.set(false, fnd("10.8.0.1", "tcp/23", plugincontract.SeverityCritical, "Telnet esposto"))
	r = eseguiWorkflow(t, router, nil, wf.ID)
	require.Equal(t, model.RunSuccess, r.Status, r.Error)
	assert.Equal(t, model.RunSkipped, stato(r, "nuovi"))
	assert.Equal(t, model.RunSuccess, stato(r, "risolti"))
	visti = sink.prendi()
	require.Len(t, visti, 1)
	require.Len(t, visti[0], 1)
	assert.Equal(t, "resolved", visti[0][0]["event"])
	assert.Equal(t, "tcp/80", visti[0][0]["key"])
	assert.NotEmpty(t, visti[0][0]["resolved_at"])

	// Run 3: lo scanner fallisce. Il run si ferma prima del nodo, e niente
	// viene risolto.
	scan.set(true)
	r = eseguiWorkflow(t, router, nil, wf.ID)
	require.Equal(t, model.RunFailed, r.Status)
	assert.Empty(t, sink.prendi())

	// Storico: un evento per passaggio, nessun doppione fra la registrazione
	// prima del nodo e quella di fine run.
	assert.Equal(t, []model.FindingEventType{model.FindingEventNew}, eventiDi("tcp/23"))
	assert.Equal(t, []model.FindingEventType{model.FindingEventNew, model.FindingEventResolved}, eventiDi("tcp/80"))
	page := pagina(t, router, nil, fmt.Sprintf("workflow_id=%d&status=open", wf.ID))
	require.Equal(t, int64(1), page.Total)
	assert.Equal(t, "tcp/23", page.Items[0].Key)

	// L'uscita del nodo nel run 2 (l'elenco è dal più recente): result con i
	// conteggi, nessuna porta findings, nessuna porta vuota.
	var out struct {
		Data map[string]any `json:"data"`
	}
	runs := call(router, http.MethodGet, fmt.Sprintf("/api/workflows/%d/runs", wf.ID), nil, nil)
	require.Equal(t, http.StatusOK, runs.Code)
	var elenco []dto.RunSummary
	require.NoError(t, json.Unmarshal(runs.Body.Bytes(), &elenco))
	require.GreaterOrEqual(t, len(elenco), 2)
	secondo := elenco[len(elenco)-2]
	w = call(router, http.MethodGet, fmt.Sprintf("/api/runs/%d", secondo.ID), nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var dettaglio dto.RunResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &dettaglio))
	for _, nr := range dettaglio.NodeRuns {
		if nr.NodeID != nodo["eventi"] {
			continue
		}
		require.NoError(t, json.Unmarshal(nr.Output, &out))
	}
	require.NotNil(t, out.Data)
	assert.NotContains(t, out.Data, "findings")
	assert.NotContains(t, out.Data, "new")
	res := out.Data["result"].(map[string]any)
	assert.Equal(t, float64(1), res["by_event"].(map[string]any)["resolved"])
}
