package test

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/flow"
)

// TestFindingsHostsAPI verifica la dimensione host attraverso l'API, su
// qualunque database (DB_TYPE): la stessa macchina vista come IP e come due
// URL è un host solo con tre endpoint, mentre l'identità dei finding resta
// per asset.
func TestFindingsHostsAPI(t *testing.T) {
	scan := &scanFinti{}
	router, db, registry := setupFindingsRouter(t, scan)
	db.Exec("DELETE FROM finding_events")
	db.Exec("DELETE FROM findings")

	w := call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
		Name:  "host-workflow",
		Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}},
	}, nil)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var wf dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
	t.Cleanup(func() { _ = flow.NewService(db, registry).Delete(wf.ID) })

	mk := func(asset, kind, key string, sev plugincontract.Severity) plugincontract.Finding {
		return plugincontract.Finding{Asset: asset, Kind: kind, Key: key, Severity: sev, Title: kind + " " + key}
	}
	all := []plugincontract.Finding{
		mk("127.0.0.1", "open-port", "tcp/18765", plugincontract.SeverityLow),
		mk("127.0.0.1", "risk-score", "asset-score", plugincontract.SeverityMedium),
		mk("http://127.0.0.1:18765", "http-exposure", "/.git/config", plugincontract.SeverityHigh),
		mk("http://127.0.0.1:18765/", "http-header", "strict-transport-security", plugincontract.SeverityMedium),
		mk("HTTPS://Example.COM./", "tls-certificate", "expiry", plugincontract.SeverityCritical),
		mk("workflow", "compliance", "iso27001/A.8.8", plugincontract.SeverityMedium),
	}
	scan.set(false, all...)
	w = call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	wfq := fmt.Sprintf("workflow_id=%d", wf.ID)

	// Lista: host nel DTO, filtro esatto, "-" per i finding senza host.
	page := listFindings(t, router, wfq)
	require.Equal(t, int64(6), page.Total)
	byAsset := map[string]dto.FindingDTO{}
	for _, it := range page.Items {
		byAsset[it.Asset] = it
	}
	assert.Equal(t, "127.0.0.1", byAsset["http://127.0.0.1:18765/"].Host)
	assert.Equal(t, "example.com", byAsset["HTTPS://Example.COM./"].Host)
	assert.Equal(t, "", byAsset["workflow"].Host)
	// L'identità non cambia: il fingerprint è quello calcolato sull'asset.
	assert.Equal(t, all[3].Fingerprint(), byAsset["http://127.0.0.1:18765/"].Fingerprint)
	assert.Equal(t, int64(4), listFindings(t, router, wfq+"&host=127.0.0.1").Total)
	assert.Equal(t, int64(1), listFindings(t, router, wfq+"&host=-").Total)
	assert.Equal(t, int64(0), listFindings(t, router, wfq+"&host=127.0.0").Total, "il filtro è esatto")

	// Dettaglio.
	w = call(router, http.MethodGet, fmt.Sprintf("/api/findings/%d", byAsset["http://127.0.0.1:18765"].ID), nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var detail dto.FindingDetailDTO
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &detail))
	assert.Equal(t, "127.0.0.1", detail.Host)

	// GET /api/findings/hosts: non deve finire in /:id.
	hosts := func(q string) dto.HostPage {
		t.Helper()
		w := call(router, http.MethodGet, "/api/findings/hosts?"+q, nil, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var p dto.HostPage
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &p))
		return p
	}
	hp := hosts(wfq)
	require.Equal(t, int64(3), hp.Total)
	require.Len(t, hp.Items, 3)
	assert.Equal(t, "example.com", hp.Items[0].Host, "prima la gravità massima")
	local := hp.Items[1]
	assert.Equal(t, "127.0.0.1", local.Host)
	assert.Equal(t, int64(4), local.Open)
	assert.Equal(t, "high", local.MaxSeverity)
	assert.Equal(t, map[string]int64{"critical": 0, "high": 1, "medium": 2, "low": 1, "info": 0}, local.BySeverity)
	assert.Equal(t, []string{"127.0.0.1", "http://127.0.0.1:18765", "http://127.0.0.1:18765/"}, local.Endpoints)
	assert.Equal(t, int64(3), local.EndpointsTotal)
	assert.WithinDuration(t, time.Now(), local.LastSeen, time.Hour)
	assert.Equal(t, "", hp.Items[2].Host, "il gruppo senza host")

	hp = hosts(wfq + "&size=1&page=2")
	assert.Equal(t, int64(3), hp.Total)
	require.Len(t, hp.Items, 1)
	assert.Equal(t, "127.0.0.1", hp.Items[0].Host)
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodGet, "/api/findings/hosts?severity=boh", nil, nil).Code)

	// Riepilogo: 2 host veri ("workflow" non è un host), 5 endpoint, la
	// classifica per host.
	w = call(router, http.MethodGet, "/api/dashboard/summary", nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var sum dto.DashboardSummary
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &sum))
	assert.Equal(t, int64(6), sum.OpenTotal)
	assert.Equal(t, int64(2), sum.Assets)
	assert.Equal(t, int64(2), sum.FindingHosts)
	assert.Equal(t, int64(5), sum.Endpoints)
	require.Len(t, sum.TopAssets, 3)
	assert.Equal(t, dto.AssetSummary{Asset: "127.0.0.1", Open: 4, MaxSeverity: "high", Endpoints: 3, Tags: []string{}}, sum.TopAssets[1])

	// CSV con la colonna host (la diciannovesima: dopo vengono i metadati
	// dell'host).
	w = call(router, http.MethodGet, "/api/findings/export.csv?"+wfq+"&host=example.com", nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	rows, err := csv.NewReader(w.Body).ReadAll()
	require.NoError(t, err)
	require.Len(t, rows, 2)
	assert.Equal(t, "host", rows[0][18])
	assert.Equal(t, "example.com", rows[1][18])

	// Report HTML raggruppato per host, con l'asset di ogni finding.
	w = call(router, http.MethodGet, "/api/reports/findings.html?"+wfq+"&host="+url.QueryEscape("127.0.0.1"), nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	body := w.Body.String()
	assert.Contains(t, body, "Finding per host")
	assert.Contains(t, body, "Asset: http://127.0.0.1:18765/<br>")
	assert.Equal(t, 1, strings.Count(body, "<h3>"), "un host solo")

	// Backfill: una riga salvata senza host lo riceve all'avvio successivo.
	require.NoError(t, db.Model(&model.Finding{}).Where("workflow_id = ?", wf.ID).Update("host", "").Error)
	n, err := findings.BackfillHosts(db)
	require.NoError(t, err)
	assert.Equal(t, 5, n, "la riga workflow resta senza host")
	assert.Equal(t, int64(4), listFindings(t, router, wfq+"&host=127.0.0.1").Total)
	n, err = findings.BackfillHosts(db)
	require.NoError(t, err)
	assert.Zero(t, n, "idempotente")
}
