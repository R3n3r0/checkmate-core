package test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// openaiModels è un endpoint OpenAI finto che risponde solo a GET /v1/models
// con la chiave giusta.
func openaiModels(t *testing.T, chiave string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/v1/models" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+chiave {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"message":"invalid api key"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"llama3.1"}]}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// settingsEnv prepara l'ambiente: chiave di cifratura in un file temporaneo
// (mai nella directory dei test) e tabella settings vuota.
func settingsEnv(t *testing.T) string {
	t.Helper()
	keyFile := filepath.Join(t.TempDir(), "dati", "secret.key")
	t.Setenv("CHECKMATE_SECRET_KEY", "")
	t.Setenv("CHECKMATE_SECRET_KEY_FILE", keyFile)
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv("NETGUARD_BLOCK_PRIVATE", "")
	return keyFile
}

func svuotaSettings(db *gorm.DB) {
	db.Exec("DELETE FROM settings")
	db.Exec("DELETE FROM audit_events")
}

func getLLM(t *testing.T, router *gin.Engine, hdr map[string]string) map[string]any {
	t.Helper()
	w := call(router, http.MethodGet, "/api/settings/llm", nil, hdr)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var out map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
	return out
}
