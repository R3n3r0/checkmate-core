package test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/flow"
	"go-va-continous-scanner/services/report"
)

// TestReportAPI scarica il report in PDF e in HTML, con i filtri della lista.
func TestReportAPI(t *testing.T) {
	scan := &scanFinti{}
	router, db, registry := setupFindingsRouter(t, scan)

	w := call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
		Name:  "rp-workflow <b>",
		Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}},
	}, nil)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var wf dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
	t.Cleanup(func() { _ = flow.NewService(db, registry).Delete(wf.ID) })

	scan.set(false,
		fnd("10.8.0.1", "tcp/22", plugincontract.SeverityCritical, "<script>alert('x')</script>"),
		fnd("10.8.0.1", "tcp/23", plugincontract.SeverityMedium, "Telnet àèìòù Кириллица"),
		fnd("10.8.0.2", "tcp/80", plugincontract.SeverityLow, "HTTP senza TLS"),
	)
	w = call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	wfq := fmt.Sprintf("workflow_id=%d", wf.ID)

	// PDF.
	w = call(router, http.MethodGet, "/api/reports/findings.pdf?"+wfq+"&title="+url.QueryEscape("Report àèì"), nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "application/pdf", w.Header().Get("Content-Type"))
	assert.Contains(t, w.Header().Get("Content-Disposition"), "attachment")
	assert.True(t, bytes.HasPrefix(w.Body.Bytes(), []byte("%PDF-")))
	assert.GreaterOrEqual(t, bytes.Count(w.Body.Bytes(), []byte("/Type /Page\n")), 4)

	// HTML: tutti i finding, escapati, con la CSP del report.
	w = call(router, http.MethodGet, "/api/reports/findings.html?"+wfq+"&title="+url.QueryEscape("<script>t</script>"), nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
	assert.Equal(t, report.HTMLContentSecurityPolicy, w.Header().Get("Content-Security-Policy"))
	body := w.Body.String()
	assert.NotContains(t, body, "<script")
	assert.Contains(t, body, "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;")
	assert.Contains(t, body, "Telnet àèìòù Кириллица")
	assert.Contains(t, body, "HTTP senza TLS")
	assert.Contains(t, body, "fd-scan@so", "l'appendice elenca i plugin")
	assert.Contains(t, body, "rp-workflow &lt;b&gt;")

	// Filtri: solo i critici.
	w = call(router, http.MethodGet, "/api/reports/findings.html?"+wfq+"&severity=critical", nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	body = w.Body.String()
	assert.Contains(t, body, "alert(")
	assert.NotContains(t, body, "Telnet")
	assert.NotContains(t, body, "HTTP senza TLS")

	// Default aperti: dopo un run che non li riporta più, il report è vuoto;
	// con status=resolved tornano.
	scan.set(false)
	w = call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = call(router, http.MethodGet, "/api/reports/findings.html?"+wfq, nil, nil)
	assert.NotContains(t, w.Body.String(), "Telnet")
	w = call(router, http.MethodGet, "/api/reports/findings.html?"+wfq+"&status=resolved", nil, nil)
	assert.Contains(t, w.Body.String(), "Telnet")
	w = call(router, http.MethodGet, "/api/reports/findings.pdf?"+wfq, nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.True(t, bytes.HasPrefix(w.Body.Bytes(), []byte("%PDF-")), "anche un report vuoto è un PDF")

	// Filtro non valido: 400 in JSON.
	w = call(router, http.MethodGet, "/api/reports/findings.pdf?severity=boh", nil, nil)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.True(t, strings.HasPrefix(w.Header().Get("Content-Type"), "application/json"))
}
