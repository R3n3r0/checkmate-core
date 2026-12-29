package test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// Con l'SSO: viewer legge triage, storia e commenti ma non scrive (403),
// operator e admin scrivono e l'autore è l'utente; senza Origin la sessione
// non basta (CSRF); ogni scrittura è nell'audit log.
func TestTriageRuoliSSO(t *testing.T) {
	router, db, idp := oidcEnv(t)
	ora := time.Now().UTC()
	f := model.Finding{Fingerprint: strings.Repeat("e", 32), WorkflowID: 987654, Asset: "10.8.1.1", Host: "10.8.1.1",
		Kind: "open-port", Key: "tcp/23", Severity: "high", SeverityRank: 3, Title: "telnet", Status: model.FindingOpen,
		FirstSeen: ora, LastSeen: ora, TriageState: model.TriageNone}
	require.NoError(t, db.Create(&f).Error)
	t.Cleanup(func() {
		for _, m := range []any{&model.FindingTriageEvent{}, &model.FindingComment{}, &model.Finding{}} {
			db.Session(&gorm.Session{}).Where("workflow_id = ?", 987654).Delete(m)
		}
	})
	triagePath := fmt.Sprintf("/api/findings/%d/triage", f.ID)
	commentPath := fmt.Sprintf("/api/findings/%d/comments", f.ID)
	ack := `{"state":"acknowledged"}`

	idp.setUser("vera", "vera@example.com", "cm-view")
	viewer := []*http.Cookie{login(t, router)}
	assert.Equal(t, http.StatusOK, browser(router, http.MethodGet, fmt.Sprintf("/api/findings/%d/history", f.ID), "", viewer, nil).Code)
	assert.Equal(t, http.StatusOK, browser(router, http.MethodGet, "/api/findings?triage=active", "", viewer, nil).Code)
	assert.Equal(t, http.StatusForbidden, browser(router, http.MethodPatch, triagePath, ack, viewer, sameOrigin).Code)
	assert.Equal(t, http.StatusForbidden, browser(router, http.MethodPost, commentPath, `{"text":"x"}`, viewer, sameOrigin).Code)
	assert.Equal(t, http.StatusForbidden, browser(router, http.MethodPost, "/api/findings/triage",
		fmt.Sprintf(`{"ids":[%d],"state":"acknowledged"}`, f.ID), viewer, sameOrigin).Code)

	idp.setUser("otto", "otto@example.com", "cm-op")
	op := []*http.Cookie{login(t, router)}
	assert.Equal(t, http.StatusForbidden, browser(router, http.MethodPatch, triagePath, ack, op, nil).Code, "senza Origin")
	assert.Equal(t, http.StatusForbidden, browser(router, http.MethodPatch, triagePath, ack, op,
		map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}).Code)
	w := browser(router, http.MethodPatch, triagePath, `{"state":"acknowledged","assignee":"otto@example.com"}`, op, sameOrigin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "otto@example.com", decodeDetail(t, w.Body.Bytes()).TriageUpdatedBy)
	w = browser(router, http.MethodPost, commentPath, `{"text":"ci lavoro io"}`, op, sameOrigin)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var c dto.FindingCommentDTO
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &c))
	assert.Equal(t, "otto@example.com", c.Author)

	idp.setUser("ada", "ada@example.com", "cm-admin")
	admin := []*http.Cookie{login(t, router)}
	w = browser(router, http.MethodPost, "/api/findings/triage", fmt.Sprintf(`{"ids":[%d],"state":"false_positive","reason":"banner finto"}`, f.ID), admin, sameOrigin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	w = browser(router, http.MethodGet, fmt.Sprintf("/api/findings/%d/history", f.ID), "", viewer, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var hist []dto.TriageEventDTO
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &hist))
	require.Len(t, hist, 2)
	assert.Equal(t, "ada@example.com", hist[0].Actor)
	assert.Equal(t, "otto@example.com", hist[1].Actor)

	// Senza credenziali: 401 anche in lettura.
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodGet, fmt.Sprintf("/api/findings/%d/history", f.ID), nil, nil).Code)

	w = call(router, http.MethodGet, "/api/audit?size=100", nil, map[string]string{"Authorization": "Bearer sso-adm"})
	require.Equal(t, http.StatusOK, w.Code)
	var page dto.AuditPage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	found := map[string][]string{}
	for _, e := range page.Items {
		if e.User != "" && strings.HasPrefix(e.Path, "/api/findings") {
			k := e.User + " " + e.Method + " " + e.Path
			found[k] = append(found[k], fmt.Sprintf("%s %d", e.Role, e.Status))
		}
	}
	assert.Contains(t, found["vera@example.com PATCH "+triagePath], "viewer 403")
	assert.Contains(t, found["otto@example.com PATCH "+triagePath], "operator 200")
	assert.Contains(t, found["otto@example.com PATCH "+triagePath], "operator 403", "anche i rifiuti CSRF")
	assert.Contains(t, found["otto@example.com POST "+commentPath], "operator 201")
	assert.Contains(t, found["ada@example.com POST /api/findings/triage"], "admin 200")
}
