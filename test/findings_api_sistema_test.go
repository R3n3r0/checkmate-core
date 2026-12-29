package test

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"go-va-continous-scanner/controller"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/audit"
	"go-va-continous-scanner/services/findings"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// TestHealth verifica /health: senza token, soggetto al controllo di Host, e
// 503 quando il database non risponde.
func TestHealth(t *testing.T) {
	t.Setenv("API_TOKEN", "health-op")
	router, _, _ := setupFindingsRouter(t, &scanFinti{})

	w := call(router, http.MethodGet, "/health", nil, map[string]string{"Host": "localhost:8080"})
	require.Equal(t, http.StatusOK, w.Code, "health non chiede il token")
	assert.JSONEq(t, `{"status":"ok","db":"ok"}`, w.Body.String())
	assert.Equal(t, http.StatusForbidden,
		call(router, http.MethodGet, "/health", nil, map[string]string{"Host": "evil.example"}).Code,
		"il controllo di Host vale anche per health")
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodGet, "/api/metrics", nil, nil).Code,
		"le metriche stanno sotto /api e chiedono il token")

	// Database chiuso: 503 senza dettagli dell'errore.
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "h.db")), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, _ := db.DB()
	require.NoError(t, sqlDB.Close())
	broken := gin.New()
	ctl := controller.NewSystemController(db, findings.NewStore(db), audit.NewStore(db), pluginhost.NewRegistry())
	broken.GET("/health", ctl.Health)
	w = call(broken, http.MethodGet, "/health", nil, nil)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.JSONEq(t, `{"status":"error","db":"error"}`, w.Body.String())
}

// TestAuditAPI verifica che l'audit log registri le richieste che modificano
// lo stato con il ruolo giusto, comprese quelle rifiutate, e che non registri
// le letture.
func TestAuditAPI(t *testing.T) {
	t.Setenv("API_TOKEN", "audit-op")
	t.Setenv("ADMIN_TOKEN", "audit-adm")
	router, db, _ := setupFindingsRouter(t, &scanFinti{})
	db.Exec("DELETE FROM audit_events")
	op := map[string]string{"Authorization": "Bearer audit-op"}
	adm := map[string]string{"Authorization": "Bearer audit-adm"}

	// operatore: crea un trigger su un workflow che non esiste (400 o 404,
	// conta che venga registrato con il suo ID).
	w := call(router, http.MethodPost, "/api/workflows/424242/triggers", map[string]string{"cron_expr": "@every 1h"}, op)
	opStatus := w.Code
	// operatore su un'operazione riservata: 401.
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodDelete, "/api/plugins/nessuno@so", nil, op).Code)
	// admin: passa Guard, il plugin non c'è.
	admStatus := call(router, http.MethodDelete, "/api/plugins/nessuno@so", nil, adm).Code
	// anonimo: 401.
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodPost, "/api/workflows", map[string]string{}, nil).Code)
	// lettura: non registrata.
	assert.Equal(t, http.StatusOK, call(router, http.MethodGet, "/api/workflows", nil, op).Code)

	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodGet, "/api/audit", nil, nil).Code)
	w = call(router, http.MethodGet, "/api/audit?size=10", nil, op)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var page dto.AuditPage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	require.Equal(t, int64(4), page.Total)
	require.Len(t, page.Items, 4)

	// Dal più recente.
	want := []struct {
		method, path, role, target string
		status                     int
	}{
		{http.MethodPost, "/api/workflows", "anonymous", "", http.StatusUnauthorized},
		{http.MethodDelete, "/api/plugins/nessuno@so", "admin", "nessuno@so", admStatus},
		{http.MethodDelete, "/api/plugins/nessuno@so", "operator", "nessuno@so", http.StatusUnauthorized},
		{http.MethodPost, "/api/workflows/424242/triggers", "operator", "424242", opStatus},
	}
	for i, wnt := range want {
		got := page.Items[i]
		assert.Equal(t, wnt.method, got.Method, "evento %d", i)
		assert.Equal(t, wnt.path, got.Path, "evento %d", i)
		assert.Equal(t, wnt.role, got.Role, "evento %d", i)
		assert.Equal(t, wnt.target, got.TargetID, "evento %d", i)
		assert.Equal(t, wnt.status, got.Status, "evento %d", i)
	}

	// Il token non deve finire nel database.
	var leaked int64
	db.Model(&model.AuditEvent{}).Where("path LIKE ? OR remote_addr LIKE ? OR target_id LIKE ?",
		"%audit-%", "%audit-%", "%audit-%").Count(&leaked)
	assert.Zero(t, leaked)
}
