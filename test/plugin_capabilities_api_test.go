package test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/model"
)

// La concessione di capability a un plugin è riservata all'amministratore;
// la lettura no. Con un plugin installato senza rootfs non si concede nulla.
func TestCapabilitiesPluginRuoli(t *testing.T) {
	t.Setenv("API_TOKEN", "cap-op")
	t.Setenv("ADMIN_TOKEN", "cap-adm")
	t.Setenv("ALLOWED_HOSTS", "")
	t.Setenv("BIND_ADDR", "")
	router, db, _ := setupFindingsRouter(t, &scanFinti{})
	op := map[string]string{"Authorization": "Bearer cap-op"}
	adm := map[string]string{"Authorization": "Bearer cap-adm"}
	corpo := map[string]any{"granted": []string{"CAP_NET_RAW"}}

	w := call(router, http.MethodPut, "/api/plugins/lan-cap@subprocess/capabilities", corpo, op)
	// Come per l'installazione: con ADMIN_TOKEN serve quel token (401).
	assert.Equal(t, http.StatusUnauthorized, w.Code, "l'operatore non concede capability: %s", w.Body.String())
	assert.Contains(t, w.Body.String(), "ADMIN_TOKEN")
	w = call(router, http.MethodPut, "/api/plugins/lan-cap@subprocess/capabilities", corpo, adm)
	assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())

	rec := model.InstalledPlugin{EntryID: "lan-cap@subprocess", Name: "lan-cap", Runtime: "subprocess", Trust: model.TrustUntrusted,
		Path: "/inesistente/lan-cap", APIVersion: 1, Enabled: true, CapabilitiesRequested: `["CAP_NET_RAW"]`}
	require.NoError(t, db.Create(&rec).Error)
	t.Cleanup(func() { db.Unscoped().Delete(&rec) })

	w = call(router, http.MethodGet, "/api/plugins/lan-cap@subprocess/capabilities", nil, op)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `"requested":["CAP_NET_RAW"]`)
	assert.Contains(t, w.Body.String(), `"grantable":false`)

	w = call(router, http.MethodPut, "/api/plugins/lan-cap@subprocess/capabilities", corpo, adm)
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "rootfs")
	w = call(router, http.MethodPut, "/api/plugins/lan-cap@subprocess/capabilities", map[string]any{"granted": []string{"CAP_SYS_ADMIN"}}, adm)
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "non concedibile")
}
