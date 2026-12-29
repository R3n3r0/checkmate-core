package middleware

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/metrics"
)

// RouteNonTrovata è la label route delle richieste senza una route
// registrata: i 404 e le pagine della console servite dal fallback.
const RouteNonTrovata = "unmatched"

// HTTPMetrics conta le richieste HTTP in checkmate_http_requests_total e ne
// misura la durata. La route è il template registrato in gin
// (/api/workflows/:id), mai il percorso della richiesta: con il percorso
// grezzo ogni ID, ogni scansione di un crawler, diventerebbe una serie.
//
// Va registrato per primo: così conta anche le richieste che Guard rifiuta.
func HTTPMetrics() gin.HandlerFunc {
	return func(c *gin.Context) {
		inizio := time.Now()
		c.Next()
		route := c.FullPath()
		if route == "" {
			route = RouteNonTrovata
		}
		metodo := metodoMetrica(c.Request.Method)
		metrics.RichiesteHTTP.Inc(metodo, route, strconv.Itoa(c.Writer.Status()))
		metrics.DurataHTTP.Osserva(time.Since(inizio).Seconds(), metodo, route)
	}
}

// metodoMetrica riconduce il metodo a un insieme chiuso: un client può
// mandarne di inventati, e ognuno sarebbe una serie nuova.
func metodoMetrica(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return m
	}
	return "OTHER"
}

// MetricsAuth protegge GET /metrics, che sta fuori da /api (dove Prometheus la
// cerca) e quindi fuori dai controlli di credenziale di Guard; il controllo
// dell'Host di Guard vale comunque. Passa chi porta:
//
//   - METRICS_TOKEN, il token pensato per lo scrape: dà accesso alle sole
//     metriche, così nella config di Prometheus non finisce API_TOKEN;
//   - API_TOKEN o ADMIN_TOKEN, o una sessione SSO di qualunque ruolo.
//
// Senza credenziali passa solo se l'API stessa è aperta (loopback senza
// token né SSO) e METRICS_TOKEN non è impostato: impostarlo chiude /metrics
// anche in sviluppo.
func MetricsAuth(cfg Config) gin.HandlerFunc {
	return func(c *gin.Context) {
		r := c.Request
		if cfg.MetricsToken != "" && validBearer(r.Header.Get("Authorization"), cfg.MetricsToken) {
			c.Next()
			return
		}
		p := Identify(cfg, r)
		ruolo := EffectiveRole(cfg, p)
		if ruolo == model.RoleAnonymous || (p.Auth == AuthNone && cfg.MetricsToken != "") {
			c.Header("WWW-Authenticate", `Bearer realm="checkmate-metrics"`)
			abort(c, http.StatusUnauthorized, "metriche protette: usa METRICS_TOKEN, API_TOKEN o ADMIN_TOKEN come Bearer")
			return
		}
		// Le metriche contano le risorse di tutti i team, come /api/metrics.
		if !p.Accesso().Tutto {
			abort(c, http.StatusForbidden, "operazione non disponibile a chi lavora per team: riguarda risorse di tutti i team")
			return
		}
		c.Next()
	}
}
