package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// orologioFinto è un orologio controllabile dal test: avanza solo quando il
// test lo chiede, così il reset nel tempo si verifica senza attese reali.
type orologioFinto struct {
	mu sync.Mutex
	t  time.Time
}

func (o *orologioFinto) ora() time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.t
}

func (o *orologioFinto) avanza(d time.Duration) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.t = o.t.Add(d)
}

// TestLimitatoreBurstEReset: a burst pieno passano Burst richieste, la
// successiva è negata, e dopo che l'orologio avanza abbastanza da ricaricare
// un gettone la richiesta passa di nuovo.
func TestLimitatoreBurstEReset(t *testing.T) {
	clk := &orologioFinto{t: time.Unix(1700000000, 0)}
	// 60 al minuto = 1 al secondo, burst 3.
	lim := nuovoLimitatore(60, 3, clk.ora)

	for i := 0; i < 3; i++ {
		ok, _ := lim.consenti("a")
		assert.True(t, ok, "le prime %d richieste stanno nel burst", 3)
	}
	ok, attesa := lim.consenti("a")
	assert.False(t, ok, "la quarta supera il burst")
	assert.Greater(t, attesa, time.Duration(0), "indica quanto aspettare")
	assert.LessOrEqual(t, attesa, time.Second, "un gettone al secondo: al più un secondo")

	// Non basta mezzo secondo (mezzo gettone).
	clk.avanza(500 * time.Millisecond)
	ok, _ = lim.consenti("a")
	assert.False(t, ok, "mezzo secondo = mezzo gettone, non basta")

	// Un altro mezzo secondo completa il gettone.
	clk.avanza(500 * time.Millisecond)
	ok, _ = lim.consenti("a")
	assert.True(t, ok, "dopo un secondo il gettone si è ricaricato")
}

// TestLimitatorePerPrincipal: i secchi sono indipendenti per chiave; esaurire
// quello di un principal non tocca l'altro.
func TestLimitatorePerPrincipal(t *testing.T) {
	clk := &orologioFinto{t: time.Unix(1700000000, 0)}
	lim := nuovoLimitatore(60, 2, clk.ora)

	for i := 0; i < 2; i++ {
		ok, _ := lim.consenti("a")
		require.True(t, ok)
	}
	ok, _ := lim.consenti("a")
	assert.False(t, ok, "a ha esaurito il suo secchiello")

	ok, _ = lim.consenti("b")
	assert.True(t, ok, "b ha il proprio secchiello, pieno")
}

func rateRouter(cfg RateLimitConfig) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		// Simula Guard: un principal con token statico operator.
		c.Set(principalKey, Principal{Auth: AuthToken, Role: "operator"})
		c.Next()
	}, RateLimit(cfg))
	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	r.POST("/api/workflows/:id/run", ok)
	r.POST("/api/plugins/execute", ok)
	r.GET("/api/workflows", ok)
	return r
}

func richiesta(r *gin.Engine, method, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(""))
	req.Host = "localhost:8080"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// TestRateLimitMiddleware429: oltre il burst l'endpoint che avvia esecuzioni
// risponde 429 con Retry-After; le GET non limitate passano sempre.
func TestRateLimitMiddleware429(t *testing.T) {
	clk := &orologioFinto{t: time.Unix(1700000000, 0)}
	r := rateRouter(RateLimitConfig{PerMinuto: 60, Burst: 2, Applica: AvviaEsecuzione, Orologio: clk.ora})

	assert.Equal(t, http.StatusOK, richiesta(r, http.MethodPost, "/api/workflows/5/run").Code)
	assert.Equal(t, http.StatusOK, richiesta(r, http.MethodPost, "/api/workflows/5/run").Code)

	w := richiesta(r, http.MethodPost, "/api/workflows/5/run")
	assert.Equal(t, http.StatusTooManyRequests, w.Code, "la terza supera il burst")
	assert.NotEmpty(t, w.Header().Get("Retry-After"), "429 porta Retry-After")

	// Le richieste non comprese in Applica non consumano gettoni e passano.
	for i := 0; i < 10; i++ {
		assert.Equal(t, http.StatusOK, richiesta(r, http.MethodGet, "/api/workflows").Code)
	}

	// Dopo un minuto il secchiello è di nuovo pieno.
	clk.avanza(time.Minute)
	assert.Equal(t, http.StatusOK, richiesta(r, http.MethodPost, "/api/workflows/5/run").Code)
}

// TestRateLimitDisattivato: con PerMinuto <= 0 il middleware è un passante,
// nessuna richiesta viene mai limitata (comportamento per i test di
// integrazione).
func TestRateLimitDisattivato(t *testing.T) {
	r := rateRouter(RateLimitConfig{PerMinuto: 0, Applica: AvviaEsecuzione})
	for i := 0; i < 50; i++ {
		assert.Equal(t, http.StatusOK, richiesta(r, http.MethodPost, "/api/plugins/execute").Code)
	}
}

// TestAvviaEsecuzione: la predicato copre run, run-assets, resume,
// plugins/execute e la prova LLM, solo in POST, e lascia fuori il resto.
func TestAvviaEsecuzione(t *testing.T) {
	limitati := []struct{ m, p string }{
		{http.MethodPost, "/api/plugins/execute"},
		{http.MethodPost, "/api/settings/llm/test"},
		{http.MethodPost, "/api/workflows/7/run"},
		{http.MethodPost, "/api/workflows/7/run-assets"},
		{http.MethodPost, "/api/runs/12/resume"},
	}
	for _, c := range limitati {
		assert.True(t, AvviaEsecuzione(c.m, c.p), "%s %s è limitato", c.m, c.p)
	}
	liberi := []struct{ m, p string }{
		{http.MethodGet, "/api/workflows/7/run"},
		{http.MethodGet, "/api/workflows"},
		{http.MethodPost, "/api/workflows"},
		{http.MethodPost, "/api/workflows/7"},
		{http.MethodGet, "/api/runs/12/resume"},
		{http.MethodDelete, "/api/workflows/7/run-assets"},
	}
	for _, c := range liberi {
		assert.False(t, AvviaEsecuzione(c.m, c.p), "%s %s non è limitato", c.m, c.p)
	}
}

// TestChiavePrincipale: chiavi distinte per modo di autenticazione, così il
// rate limiting conta il principal giusto.
func TestChiavePrincipale(t *testing.T) {
	gin.SetMode(gin.TestMode)
	caso := func(p Principal) string {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/api/plugins/execute", nil)
		c.Set(principalKey, p)
		return ChiavePrincipale(c)
	}
	assert.Equal(t, "apikey:42", caso(Principal{Auth: AuthAPIKey, KeyID: 42}))
	assert.Equal(t, "oidc:sub-1", caso(Principal{Auth: AuthOIDC, Subject: "sub-1"}))
	assert.Equal(t, "token:operator", caso(Principal{Auth: AuthToken, Role: "operator"}))
	// Senza credenziali: per indirizzo del client.
	assert.True(t, strings.HasPrefix(caso(Principal{Auth: AuthNone}), "ip:"))
}
