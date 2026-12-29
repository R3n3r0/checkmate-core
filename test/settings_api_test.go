package test

import (
	"encoding/json"
	"net/http"
	"os"
	"runtime"
	"testing"

	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSettingsLLMAPI: lettura per tutti, modifica e prova solo con
// ADMIN_TOKEN, la chiave mai nelle risposte, nell'audit log o nel DB in
// chiaro, e il file della chiave creato con 0600.
func TestSettingsLLMAPI(t *testing.T) {
	keyFile := settingsEnv(t)
	t.Setenv("API_TOKEN", "set-op")
	t.Setenv("ADMIN_TOKEN", "set-adm")
	router, db, _ := setupFindingsRouter(t, &scanFinti{})
	svuotaSettings(db)
	op := map[string]string{"Authorization": "Bearer set-op"}
	adm := map[string]string{"Authorization": "Bearer set-adm"}
	const key = "sk-test-abcdefghijkl1234"
	srv := openaiModels(t, key)

	// Vuoto: nessuna configurazione in uso.
	got := getLLM(t, router, op)
	assert.Equal(t, false, got["api_key_set"])
	assert.Equal(t, "none", got["effective"].(map[string]any)["source"])
	assert.Equal(t, "gpt-4o-mini", got["default_model"])
	assert.Nil(t, got["updated_at"])

	body := map[string]any{"base_url": srv.URL + "/v1", "model": "llama3.1", "allow_http": true, "api_key": key}
	// L'operatore non può né salvare né provare.
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodPut, "/api/settings/llm", body, op).Code)
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodPost, "/api/settings/llm/test", body, op).Code)
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodPut, "/api/settings/llm", body, nil).Code)
	_, err := os.Stat(keyFile)
	require.True(t, os.IsNotExist(err), "nessuna chiave generata finché non si salva un segreto")

	// Validazione.
	for nome, b := range map[string]map[string]any{
		"http senza allow_http": {"base_url": srv.URL + "/v1"},
		"credenziali":           {"base_url": "https://u:p@api.example/v1"},
		"query":                 {"base_url": "https://api.example/v1?k=1"},
		"campo sconosciuto":     {"base_url": "https://api.example/v1", "provider": "anthropic"},
		"http pubblico":         {"base_url": "http://203.0.113.5/v1", "allow_http": true},
	} {
		w := call(router, http.MethodPut, "/api/settings/llm", b, adm)
		assert.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", nome, w.Body.String())
	}

	// Prova prima di salvare, con i valori del form.
	w := call(router, http.MethodPost, "/api/settings/llm/test", body, adm)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var esito map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &esito))
	assert.Equal(t, true, esito["ok"], w.Body.String())
	assert.Equal(t, true, esito["model_found"])

	// Admin salva.
	w = call(router, http.MethodPut, "/api/settings/llm", body, adm)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.NotContains(t, w.Body.String(), key)
	assert.NotContains(t, w.Body.String(), "abcdefghijkl")
	got = getLLM(t, router, op)
	assert.Equal(t, true, got["api_key_set"])
	assert.Equal(t, "1234", got["api_key_hint"])
	assert.Equal(t, srv.URL+"/v1", got["base_url"])
	assert.Equal(t, "token admin", got["updated_by"])
	assert.NotNil(t, got["updated_at"])
	eff := got["effective"].(map[string]any)
	assert.Equal(t, "ui", eff["source"])
	assert.Equal(t, "llama3.1", eff["model"])

	// File della chiave: creato al primo salvataggio, 0600.
	st, err := os.Stat(keyFile)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	}
	primo, _ := os.ReadFile(keyFile)

	// La prova senza body usa la configurazione salvata.
	w = call(router, http.MethodPost, "/api/settings/llm/test", nil, adm)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &esito))
	assert.Equal(t, true, esito["ok"], w.Body.String())

	// Una chiave sbagliata dà un errore ripulito.
	w = call(router, http.MethodPost, "/api/settings/llm/test", map[string]any{"base_url": srv.URL + "/v1", "allow_http": true, "api_key": "sk-sbagliata-000000"}, adm)
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &esito))
	assert.Equal(t, false, esito["ok"])
	assert.Contains(t, esito["error"], "HTTP 401")
	assert.NotContains(t, w.Body.String(), "sk-sbagliata")

	// api_key omessa: resta; "": cancellata.
	w = call(router, http.MethodPut, "/api/settings/llm", map[string]any{"base_url": srv.URL + "/v1", "allow_http": true, "model": "altro"}, adm)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	got = getLLM(t, router, op)
	assert.Equal(t, true, got["api_key_set"])
	assert.Equal(t, "altro", got["model"])
	w = call(router, http.MethodPut, "/api/settings/llm", map[string]any{"base_url": srv.URL + "/v1", "allow_http": true, "api_key": ""}, adm)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	got = getLLM(t, router, op)
	assert.Equal(t, false, got["api_key_set"])
	assert.Equal(t, "", got["api_key_hint"])

	// Il file della chiave non cambia con i salvataggi successivi.
	w = call(router, http.MethodPut, "/api/settings/llm", body, adm)
	require.Equal(t, http.StatusOK, w.Code)
	dopo, _ := os.ReadFile(keyFile)
	assert.Equal(t, primo, dopo)

	// Né il DB né l'audit log contengono la chiave; l'audit registra le
	// modifiche (anche quelle rifiutate) senza body.
	var rows []model.Setting
	require.NoError(t, db.Find(&rows).Error)
	require.Len(t, rows, 1)
	assert.NotContains(t, rows[0].Value, key)
	var eventi []model.AuditEvent
	require.NoError(t, db.Where("path LIKE ?", "/api/settings/%").Find(&eventi).Error)
	assert.GreaterOrEqual(t, len(eventi), 8)
	raw, _ := json.Marshal(eventi)
	assert.NotContains(t, string(raw), key)
	assert.NotContains(t, string(raw), "sk-")
	stati := map[int]int{}
	for _, e := range eventi {
		stati[e.Status]++
	}
	assert.Positive(t, stati[http.StatusUnauthorized], "i tentativi rifiutati restano nell'audit")
	assert.Positive(t, stati[http.StatusOK])
}

// Senza ADMIN_TOKEN, API_TOKEN vale admin (come per i plugin).
func TestSettingsLLMSoloAPIToken(t *testing.T) {
	settingsEnv(t)
	t.Setenv("API_TOKEN", "set-solo")
	t.Setenv("ADMIN_TOKEN", "")
	router, db, _ := setupFindingsRouter(t, &scanFinti{})
	svuotaSettings(db)
	tok := map[string]string{"Authorization": "Bearer set-solo"}
	w := call(router, http.MethodPut, "/api/settings/llm", map[string]any{"base_url": "https://api.example.org/v1", "api_key": "sk-qualunque-123456"}, tok)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodGet, "/api/settings/llm", nil, nil).Code)
}

// Con l'SSO: viewer e operator leggono ma non salvano (403), admin salva.
func TestSettingsLLMRuoliSSO(t *testing.T) {
	settingsEnv(t)
	router, db, idp := oidcEnv(t)
	svuotaSettings(db)
	body := `{"base_url":"https://api.example.org/v1","model":"m","api_key":"sk-sso-abcdefgh5678"}`

	for _, g := range []string{"cm-view", "cm-op"} {
		idp.setUser("u-"+g, g+"@example.com", g)
		sess := login(t, router)
		w := browser(router, http.MethodGet, "/api/settings/llm", "", []*http.Cookie{sess}, nil)
		assert.Equal(t, http.StatusOK, w.Code, g)
		w = browser(router, http.MethodPut, "/api/settings/llm", body, []*http.Cookie{sess}, sameOrigin)
		assert.Equal(t, http.StatusForbidden, w.Code, "%s: %s", g, w.Body.String())
		w = browser(router, http.MethodPost, "/api/settings/llm/test", "", []*http.Cookie{sess}, sameOrigin)
		assert.Equal(t, http.StatusForbidden, w.Code, g)
	}

	idp.setUser("capo", "capo@example.com", "cm-admin")
	sess := login(t, router)
	w := browser(router, http.MethodPut, "/api/settings/llm", body, []*http.Cookie{sess}, sameOrigin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.NotContains(t, w.Body.String(), "sk-sso")
	var out map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
	assert.Equal(t, "capo@example.com", out["updated_by"])
	assert.Equal(t, "5678", out["api_key_hint"])
}
