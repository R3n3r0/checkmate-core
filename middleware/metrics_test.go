package middleware

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/metrics"
)

func metricsRouter(cfg Config) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(HTTPMetrics(), Guard(cfg))
	r.GET("/metrics", MetricsAuth(cfg), func(c *gin.Context) { c.Status(http.StatusOK) })
	r.GET("/api/metrics", func(c *gin.Context) { c.Status(http.StatusOK) })
	r.GET("/api/hosts/:id", func(c *gin.Context) { c.Status(http.StatusOK) })
	return r
}

func bearer(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }

// TestMetricsAuth: /metrics accetta METRICS_TOKEN, API_TOKEN e ADMIN_TOKEN;
// METRICS_TOKEN non apre /api.
func TestMetricsAuth(t *testing.T) {
	cfg := Config{Token: "op", AdminToken: "adm", MetricsToken: "prom", AllowedHosts: LoopbackHosts}
	r := metricsRouter(cfg)

	assert.Equal(t, http.StatusUnauthorized, do(r, http.MethodGet, "/metrics", "", nil))
	assert.Equal(t, http.StatusUnauthorized, do(r, http.MethodGet, "/metrics", "", bearer("sbagliato")))
	assert.Equal(t, http.StatusOK, do(r, http.MethodGet, "/metrics", "", bearer("prom")))
	assert.Equal(t, http.StatusOK, do(r, http.MethodGet, "/metrics", "", bearer("op")))
	assert.Equal(t, http.StatusOK, do(r, http.MethodGet, "/metrics", "", bearer("adm")))
	assert.Equal(t, http.StatusUnauthorized, do(r, http.MethodGet, "/api/metrics", "", bearer("prom")),
		"METRICS_TOKEN vale solo per /metrics")
	assert.Equal(t, http.StatusForbidden, do(r, http.MethodGet, "/metrics", "", map[string]string{
		"Host": "evil.example", "Authorization": "Bearer prom"}), "il controllo di Host vale anche per /metrics")

	// API aperta (loopback senza token): /metrics è aperta finché non c'è
	// METRICS_TOKEN.
	aperta := metricsRouter(Config{AllowedHosts: LoopbackHosts})
	assert.Equal(t, http.StatusOK, do(aperta, http.MethodGet, "/metrics", "", nil))
	soloMetriche := metricsRouter(Config{MetricsToken: "prom", AllowedHosts: LoopbackHosts})
	assert.Equal(t, http.StatusUnauthorized, do(soloMetriche, http.MethodGet, "/metrics", "", nil))
	assert.Equal(t, http.StatusOK, do(soloMetriche, http.MethodGet, "/metrics", "", bearer("prom")))

	// Una sessione SSO di qualunque ruolo legge le metriche.
	sso := metricsRouter(Config{Sessions: fakeSessions, AllowedHosts: LoopbackHosts})
	assert.Equal(t, http.StatusOK, do(sso, http.MethodGet, "/metrics", "", sess(model.RoleViewer)))
	assert.Equal(t, http.StatusUnauthorized, do(sso, http.MethodGet, "/metrics", "", nil))
}

// TestHTTPMetrics: la label route è il template, mai il percorso; i metodi
// inventati finiscono in OTHER.
func TestHTTPMetrics(t *testing.T) {
	r := metricsRouter(Config{AllowedHosts: LoopbackHosts})
	prima := metrics.RichiesteHTTP.Valore("GET", "/api/hosts/:id", "200")
	do(r, http.MethodGet, "/api/hosts/17", "", nil)
	do(r, http.MethodGet, "/api/hosts/18", "", nil)
	assert.Equal(t, prima+2, metrics.RichiesteHTTP.Valore("GET", "/api/hosts/:id", "200"))
	assert.Zero(t, metrics.RichiesteHTTP.Valore("GET", "/api/hosts/17", "200"))

	nf := metrics.RichiesteHTTP.Valore("GET", RouteNonTrovata, "404")
	do(r, http.MethodGet, "/scansione/a/caso", "", nil)
	assert.Equal(t, nf+1, metrics.RichiesteHTTP.Valore("GET", RouteNonTrovata, "404"))

	// Anche le richieste rifiutate da Guard contano.
	rif := metrics.RichiesteHTTP.Valore("GET", "/api/hosts/:id", "403")
	do(r, http.MethodGet, "/api/hosts/1", "", map[string]string{"Host": "evil.example"})
	assert.Equal(t, rif+1, metrics.RichiesteHTTP.Valore("GET", "/api/hosts/:id", "403"))

	assert.Equal(t, "OTHER", metodoMetrica("BREW"))
	assert.Equal(t, "PATCH", metodoMetrica("PATCH"))
	assert.NotZero(t, metrics.DurataHTTP.Conteggio("GET", "/api/hosts/:id"))
}

// TestFromEnvMetricsToken: METRICS_TOKEN non può coincidere con gli altri
// token, che finirebbero così nella config di Prometheus.
func TestFromEnvMetricsToken(t *testing.T) {
	t.Setenv("API_TOKEN", "op")
	t.Setenv("ADMIN_TOKEN", "adm")
	t.Setenv("ALLOWED_HOSTS", "")
	for _, tok := range []string{"op", "adm"} {
		t.Setenv("METRICS_TOKEN", tok)
		_, err := FromEnv("127.0.0.1", false)
		require.Error(t, err, tok)
		assert.Contains(t, err.Error(), "METRICS_TOKEN")
	}
	t.Setenv("METRICS_TOKEN", "prom")
	cfg, err := FromEnv("127.0.0.1", false)
	require.NoError(t, err)
	assert.Equal(t, "prom", cfg.MetricsToken)
}

// TestOpsAdmin: /api/admin/* è riservato all'amministratore con ogni metodo,
// e le sue GET finiscono nell'audit log.
func TestOpsAdmin(t *testing.T) {
	assert.True(t, AdminOnly(http.MethodGet, "/api/admin/backup"))
	assert.True(t, AdminOnly(http.MethodPost, "/api/admin/qualcosa"))
	assert.False(t, AdminOnly(http.MethodGet, "/api/administrator"))
	assert.False(t, AdminOnly(http.MethodGet, "/api/audit"))

	cfg := Config{Token: "op", AdminToken: "adm", Admin: AdminOnly, AllowedHosts: LoopbackHosts}
	var eventi []model.AuditEvent
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(Audit(cfg, func(e model.AuditEvent) { eventi = append(eventi, e) }), Guard(cfg))
	r.GET("/api/admin/backup", func(c *gin.Context) { c.Status(http.StatusOK) })
	r.GET("/api/audit", func(c *gin.Context) { c.Status(http.StatusOK) })

	assert.Equal(t, http.StatusUnauthorized, do(r, http.MethodGet, "/api/admin/backup", "", bearer("op")))
	assert.Equal(t, http.StatusOK, do(r, http.MethodGet, "/api/admin/backup", "", bearer("adm")))
	assert.Equal(t, http.StatusOK, do(r, http.MethodGet, "/api/audit", "", bearer("op")))
	require.Len(t, eventi, 2, "le GET su /api/admin finiscono nell'audit, le altre GET no")
	assert.Equal(t, http.StatusUnauthorized, eventi[0].Status)
	assert.Equal(t, model.RoleOperator, eventi[0].Role)
	assert.Equal(t, http.StatusOK, eventi[1].Status)
	assert.Equal(t, model.RoleAdmin, eventi[1].Role)
	assert.Equal(t, "/api/admin/backup", eventi[1].Path)
}
