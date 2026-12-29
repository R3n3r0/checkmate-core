package test

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/flow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func decodeAsset(t *testing.T, body []byte) dto.AssetDTO {
	t.Helper()
	var a dto.AssetDTO
	require.NoError(t, json.Unmarshal(body, &a), string(body))
	return a
}

// TestAssetsAPI percorre i metadati degli host attraverso l'API, su
// qualunque database (DB_TYPE): CRUD, validazione, e proprietario, tag e
// criticità nei finding, nei loro filtri, nel raggruppamento per host, nella
// dashboard, nell'export CSV e nel report.
func TestAssetsAPI(t *testing.T) {
	scan := &scanFinti{}
	router, db, registry := setupFindingsRouter(t, scan)
	db.Exec("DELETE FROM finding_events")
	db.Exec("DELETE FROM findings")
	db.Exec("DELETE FROM asset_meta")
	t.Cleanup(func() { db.Exec("DELETE FROM asset_meta") })

	// CRUD.
	w := call(router, http.MethodPost, "/api/assets", dto.AssetRequest{
		Host: "http://10.9.0.1:8080/", Owner: "Team Rete", Tags: []string{"DMZ", "pci"}, Criticality: "critical", Notes: "firewall",
	}, nil)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	a := decodeAsset(t, w.Body.Bytes())
	assert.Equal(t, "10.9.0.1", a.Host, "l'host è normalizzato come quello dei finding")
	assert.Equal(t, []string{"dmz", "pci"}, a.Tags)
	assert.NotEmpty(t, a.UpdatedBy)

	w = call(router, http.MethodPost, "/api/assets", dto.AssetRequest{Host: "10.9.0.1"}, nil)
	assert.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	w = call(router, http.MethodPost, "/api/assets", dto.AssetRequest{Host: "workflow"}, nil)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	w = call(router, http.MethodPost, "/api/assets", map[string]any{"host": "10.9.0.3", "proprietario": "x"}, nil)
	assert.Equal(t, http.StatusBadRequest, w.Code, "campi sconosciuti rifiutati")
	w = call(router, http.MethodPost, "/api/assets", dto.AssetRequest{Host: "10.9.0.3", Criticality: "urgente"}, nil)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodPost, "/api/assets", nil, nil).Code, "body mancante")

	w = call(router, http.MethodPost, "/api/assets", dto.AssetRequest{Host: "web.example.com", Owner: "Team Web", Tags: []string{"dmz"}, Criticality: "low"}, nil)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	web := decodeAsset(t, w.Body.Bytes())

	w = call(router, http.MethodGet, fmt.Sprintf("/api/assets/%d", a.ID), nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "firewall", decodeAsset(t, w.Body.Bytes()).Notes)
	assert.Equal(t, http.StatusNotFound, call(router, http.MethodGet, "/api/assets/999999", nil, nil).Code)
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodGet, "/api/assets/abc", nil, nil).Code)

	w = call(router, http.MethodPut, fmt.Sprintf("/api/assets/%d", web.ID), dto.AssetRequest{Host: "10.9.0.1"}, nil)
	assert.Equal(t, http.StatusConflict, w.Code, "l'host è già di un altro asset")
	w = call(router, http.MethodPut, "/api/assets/999999", dto.AssetRequest{Host: "10.9.0.8"}, nil)
	assert.Equal(t, http.StatusNotFound, w.Code)

	// Finding su tre host: due con metadati, uno senza.
	w = call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
		Name:  "assets-workflow",
		Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}},
	}, nil)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var wf dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
	t.Cleanup(func() { _ = flow.NewService(db, registry).Delete(wf.ID) })
	mk := func(asset, key string, sev plugincontract.Severity) plugincontract.Finding {
		return plugincontract.Finding{Asset: asset, Kind: "open-port", Key: key, Severity: sev, Title: "porta " + key}
	}
	scan.set(false,
		mk("10.9.0.1", "tcp/22", plugincontract.SeverityLow),
		mk("http://10.9.0.1:8080", "tcp/8080", plugincontract.SeverityMedium),
		mk("https://web.example.com/", "tcp/443", plugincontract.SeverityHigh),
		mk("10.9.0.2", "tcp/3306", plugincontract.SeverityCritical),
	)
	w = call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	wfq := fmt.Sprintf("workflow_id=%d", wf.ID)

	page := listFindings(t, router, wfq+"&host=10.9.0.1")
	require.Equal(t, int64(2), page.Total)
	for _, it := range page.Items {
		assert.Equal(t, "Team Rete", it.Owner)
		assert.Equal(t, []string{"dmz", "pci"}, it.Tags)
		assert.Equal(t, "critical", it.Criticality)
	}
	other := listFindings(t, router, wfq+"&host=10.9.0.2").Items[0]
	assert.Equal(t, "", other.Owner)
	assert.Equal(t, []string{}, other.Tags, "mai null")

	assert.Equal(t, int64(3), listFindings(t, router, wfq+"&tag=dmz").Total)
	assert.Equal(t, int64(2), listFindings(t, router, wfq+"&tag=pci").Total)
	assert.Equal(t, int64(1), listFindings(t, router, wfq+"&owner=Team+Web").Total)
	assert.Equal(t, int64(1), listFindings(t, router, wfq+"&owner=-").Total)
	assert.Equal(t, int64(2), listFindings(t, router, wfq+"&criticality=high").Total)
	assert.Equal(t, int64(1), listFindings(t, router, wfq+"&criticality=-").Total)
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodGet, "/api/findings?tag=a,b", nil, nil).Code)
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodGet, "/api/findings?criticality=boh", nil, nil).Code)

	// Raggruppamento per host: metadati e asset_id per modificarli.
	w = call(router, http.MethodGet, "/api/findings/hosts?"+wfq+"&tag=dmz", nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var hp dto.HostPage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &hp))
	require.Equal(t, int64(2), hp.Total)
	assert.Equal(t, "web.example.com", hp.Items[0].Host)
	assert.Equal(t, web.ID, hp.Items[0].AssetID)
	assert.Equal(t, "Team Web", hp.Items[0].Owner)
	assert.Equal(t, a.ID, hp.Items[1].AssetID)

	// Elenco degli asset con i finding aperti.
	w = call(router, http.MethodGet, "/api/assets?tag=dmz", nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var ap dto.AssetPage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &ap))
	require.Equal(t, int64(2), ap.Total)
	assert.Equal(t, "10.9.0.1", ap.Items[0].Host, "dal più critico")
	assert.Equal(t, int64(2), ap.Items[0].Open)
	assert.Equal(t, "medium", ap.Items[0].MaxSeverity)
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodGet, "/api/assets?criticality=boh", nil, nil).Code)

	// Dashboard: prima la criticità dell'host, poi la gravità. 10.9.0.2 ha
	// un critical ma nessuna criticità.
	w = call(router, http.MethodGet, "/api/dashboard/summary", nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var sum dto.DashboardSummary
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &sum))
	var order []string
	for _, t := range sum.TopAssets {
		order = append(order, t.Asset)
	}
	assert.Equal(t, []string{"10.9.0.1", "web.example.com", "10.9.0.2"}, order)
	assert.Equal(t, "critical", sum.TopAssets[0].Criticality)
	assert.Equal(t, "Team Rete", sum.TopAssets[0].Owner)

	// CSV: le colonne dei metadati vengono dopo le originali (poi quelle
	// del triage).
	w = call(router, http.MethodGet, "/api/findings/export.csv?"+wfq+"&host=10.9.0.1", nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	rows, err := csv.NewReader(strings.NewReader(w.Body.String())).ReadAll()
	require.NoError(t, err)
	require.Len(t, rows, 3)
	assert.Equal(t, []string{"host", "owner", "tags", "criticality"}, rows[0][18:22])
	assert.Equal(t, []string{"10.9.0.1", "Team Rete", "dmz pci", "critical"}, rows[1][18:22])

	// Report HTML: tabella degli host e filtri.
	w = call(router, http.MethodGet, "/api/reports/findings.html?"+wfq+"&owner=Team+Rete", nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "<th>Proprietario</th>")
	assert.Contains(t, w.Body.String(), "Proprietario: Team Rete · Criticità: Critica · Tag: dmz, pci")

	// Update: tutto sostituito; poi delete: i finding restano, senza
	// metadati.
	w = call(router, http.MethodPut, fmt.Sprintf("/api/assets/%d", a.ID), dto.AssetRequest{Host: "10.9.0.1", Owner: "Team Nuovo"}, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	up := decodeAsset(t, w.Body.Bytes())
	assert.Equal(t, []string{}, up.Tags)
	assert.Equal(t, "", up.Criticality)
	assert.Equal(t, int64(2), up.Open)
	assert.Equal(t, int64(0), listFindings(t, router, wfq+"&tag=pci").Total)

	assert.Equal(t, http.StatusNoContent, call(router, http.MethodDelete, fmt.Sprintf("/api/assets/%d", a.ID), nil, nil).Code)
	assert.Equal(t, http.StatusNotFound, call(router, http.MethodDelete, fmt.Sprintf("/api/assets/%d", a.ID), nil, nil).Code)
	page = listFindings(t, router, wfq+"&host=10.9.0.1")
	assert.Equal(t, int64(2), page.Total)
	assert.Equal(t, "", page.Items[0].Owner)
}
