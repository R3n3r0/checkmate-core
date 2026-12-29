package test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/services/exposuregraph"
	"go-va-continous-scanner/services/flow"
)

// TestExposureGraphAPI: le relazioni di un inventario si materializzano a
// fine run; exposure-graph@builtin, in un altro workflow, le unisce ai
// finding dello scanner e apre un percorso attack-path, che si risolve
// quando il workflow dell'inventario sparisce con le sue relazioni.
func TestExposureGraphAPI(t *testing.T) {
	t.Setenv("API_TOKEN", "eg-op")
	scan := &scanFinti{}
	router, db, registry := setupFindingsRouter(t, scan)
	rel := []findingkit.Relazione{
		findingkit.NuovaRelazione("asset", "203.0.113.50", findingkit.RelAccede, "bucket", "s3://dati-clienti"),
	}
	_, err := registry.Register(&fakeRunner{
		manifest: plugincontract.Manifest{Name: "fd-inv", APIVersion: plugincontract.APIVersion,
			Outputs: []plugincontract.Port{{Name: findingkit.PortaRelazioni, Type: findingkit.TipoRelazioni}}},
		execFn: func(plugincontract.Input) (plugincontract.Output, error) {
			return plugincontract.Output{Data: map[string]any{findingkit.PortaRelazioni: findingkit.RelazioniData(rel)}}, nil
		},
	})
	require.NoError(t, err)
	db.Exec("DELETE FROM finding_events")
	db.Exec("DELETE FROM findings")
	db.Exec("DELETE FROM relations")
	op := map[string]string{"Authorization": "Bearer eg-op"}

	// Il nodo compare fra i plugin e rifiuta una config sbagliata.
	w := call(router, http.MethodGet, "/api/plugins", nil, op)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"id":"`+exposuregraph.ID+`"`)
	w = call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
		Name:  "eg-sbagliato",
		Nodes: []dto.NodeCreateDTO{{Key: "g", Name: "grafo", PluginID: exposuregraph.ID, Config: json.RawMessage(`{"max_depth":9}`)}},
	}, op)
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	scanWf := creaWorkflow(t, router, op, dto.WorkflowCreateRequest{
		Name: "eg-scan", Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}},
	})
	t.Cleanup(func() { _ = flow.NewService(db, registry).Delete(scanWf.ID) })
	scan.set(false, fnd("203.0.113.50", "tcp/22", plugincontract.SeverityCritical, "SSH vulnerabile"))
	require.Equal(t, model.RunSuccess, eseguiWorkflow(t, router, op, scanWf.ID).Status)

	invWf := creaWorkflow(t, router, op, dto.WorkflowCreateRequest{
		Name: "eg-inventario", Nodes: []dto.NodeCreateDTO{{Key: "i", Name: "inventario", PluginID: "fd-inv@so"}},
	})
	require.Equal(t, model.RunSuccess, eseguiWorkflow(t, router, op, invWf.ID).Status)
	var n int64
	db.Model(&model.Relation{}).Where("workflow_id = ?", invWf.ID).Count(&n)
	require.Equal(t, int64(1), n, "relazioni materializzate")

	grafoWf := creaWorkflow(t, router, op, dto.WorkflowCreateRequest{
		Name: "eg-grafo",
		Nodes: []dto.NodeCreateDTO{{Key: "g", Name: "grafo", PluginID: exposuregraph.ID,
			Config: json.RawMessage(`{"source":"history","target_kinds":["bucket"]}`)}},
	})
	t.Cleanup(func() { _ = flow.NewService(db, registry).Delete(grafoWf.ID) })
	r := eseguiWorkflow(t, router, op, grafoWf.ID)
	require.Equal(t, model.RunSuccess, r.Status)
	q := "kind=" + exposuregraph.KindPercorso
	percorsi := pagina(t, router, op, q)
	require.Equal(t, int64(1), percorsi.Total)
	p := percorsi.Items[0]
	assert.Equal(t, "s3://dati-clienti", p.Asset)
	assert.Equal(t, "critical", p.Severity)
	assert.Equal(t, grafoWf.ID, p.WorkflowID)
	assert.Contains(t, p.Title, "via 203.0.113.50")

	// Via il workflow dell'inventario, via le sue relazioni: il percorso si
	// risolve al run successivo.
	require.NoError(t, flow.NewService(db, registry).Delete(invWf.ID))
	db.Model(&model.Relation{}).Count(&n)
	require.Equal(t, int64(0), n)
	require.Equal(t, model.RunSuccess, eseguiWorkflow(t, router, op, grafoWf.ID).Status)
	assert.Equal(t, int64(0), pagina(t, router, op, q).Total)
	assert.Equal(t, int64(1), pagina(t, router, op, q+"&status=resolved").Total)
}
