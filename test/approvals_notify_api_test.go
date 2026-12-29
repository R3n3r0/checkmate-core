package test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/model"
)

// TestApprovalsNotifyAPI: lettura per tutti, modifica/prova solo admin,
// validazione, nessun segreto nelle risposte, voce nell'audit log.
func TestApprovalsNotifyAPI(t *testing.T) {
	settingsEnv(t)
	t.Setenv("API_TOKEN", "an-op")
	t.Setenv("ADMIN_TOKEN", "an-adm")
	router, db, _ := setupFindingsRouter(t, &scanFinti{})
	svuotaSettings(db)
	op := map[string]string{"Authorization": "Bearer an-op"}
	adm := map[string]string{"Authorization": "Bearer an-adm"}

	// GET per tutti: default spento.
	w := call(router, http.MethodGet, "/api/settings/approvals-notify", nil, op)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var got struct {
		Config struct {
			Enabled bool   `json:"enabled"`
			Channel string `json:"channel"`
			URLEnv  string `json:"url_env"`
		} `json:"config"`
		Custom    bool    `json:"custom"`
		UpdatedBy string  `json:"updated_by"`
		UpdatedAt *string `json:"updated_at"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.False(t, got.Config.Enabled)
	assert.False(t, got.Custom)
	assert.Nil(t, got.UpdatedAt)

	// L'operatore non può salvare, provare né ripristinare.
	body := map[string]any{"enabled": true, "channel": "slack", "url_env": "SLACK_WEBHOOK_URL", "on_open": true}
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodPut, "/api/settings/approvals-notify", body, op).Code)
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodPost, "/api/settings/approvals-notify/test", body, op).Code)
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodDelete, "/api/settings/approvals-notify", nil, op).Code)
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodPut, "/api/settings/approvals-notify", body, nil).Code)

	// Validazione (admin).
	for nome, b := range map[string]map[string]any{
		"canale ignoto":       {"channel": "telegram"},
		"slack url in chiaro": {"channel": "slack", "url": "https://hooks.slack.com/x"},
		"env col valore":      {"channel": "webhook", "url_env": "https://x"},
		"pagerduty senza key": {"channel": "pagerduty"},
		"campo sconosciuto":   {"channel": "webhook", "url_env": "W", "boh": 1},
		"email senza host":    {"channel": "email", "from": "a@e", "to": []string{"b@e"}},
	} {
		w := call(router, http.MethodPut, "/api/settings/approvals-notify", b, adm)
		assert.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", nome, w.Body.String())
	}

	// Admin salva una config Slack: nel DB resta il nome della variabile.
	w = call(router, http.MethodPut, "/api/settings/approvals-notify", body, adm)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.True(t, got.Config.Enabled)
	assert.Equal(t, "slack", got.Config.Channel)
	assert.Equal(t, "SLACK_WEBHOOK_URL", got.Config.URLEnv)
	assert.Equal(t, "token admin", got.UpdatedBy)
	assert.NotContains(t, w.Body.String(), "hooks.slack.com")

	var rows []model.Setting
	require.NoError(t, db.Where("name = ?", "approvals_notify").Find(&rows).Error)
	require.Len(t, rows, 1)
	assert.Contains(t, rows[0].Value, "SLACK_WEBHOOK_URL")
	assert.NotContains(t, rows[0].Value, "hooks.slack.com")

	// Prova notifica verso un webhook finto (http su loopback: canale webhook).
	var colpito atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if len(b) > 0 {
			colpito.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	t.Setenv("NOTIFY_TEST_WEBHOOK", srv.URL)
	provaBody := map[string]any{"enabled": true, "channel": "webhook", "url_env": "NOTIFY_TEST_WEBHOOK", "on_open": true}
	w = call(router, http.MethodPost, "/api/settings/approvals-notify/test", provaBody, adm)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var esito struct {
		OK          bool   `json:"ok"`
		Channel     string `json:"channel"`
		Destination string `json:"destination"`
		Error       string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &esito))
	assert.True(t, esito.OK, w.Body.String())
	assert.Equal(t, "webhook", esito.Channel)
	assert.Equal(t, int32(1), colpito.Load())

	// DELETE ripristina il default spento.
	w = call(router, http.MethodDelete, "/api/settings/approvals-notify", nil, adm)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.False(t, got.Config.Enabled)
	assert.False(t, got.Custom)

	// L'audit log registra le richieste (anche quelle rifiutate), senza segreti.
	var eventi []model.AuditEvent
	require.NoError(t, db.Where("path LIKE ?", "/api/settings/approvals-notify%").Find(&eventi).Error)
	assert.GreaterOrEqual(t, len(eventi), 5)
	raw, _ := json.Marshal(eventi)
	assert.NotContains(t, string(raw), "hooks.slack.com")
	stati := map[int]int{}
	for _, e := range eventi {
		stati[e.Status]++
	}
	assert.Positive(t, stati[http.StatusUnauthorized], "i tentativi rifiutati restano nell'audit")
	assert.Positive(t, stati[http.StatusOK])
}
