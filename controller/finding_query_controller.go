package controller

import (
	"go-va-continous-scanner/services/findings"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
)

// ListFindings elenca i finding, dal più grave e dal visto più di recente.
// @Summary Elenca i finding
// @Tags findings
// @Produce json
// @Param status query string false "open (default), resolved o all"
// @Param severity query string false "gravità minima: info, low, medium, high, critical"
// @Param asset query string false "asset esatto"
// @Param host query string false "host esatto (ricavato dall'asset); - per i finding senza host"
// @Param kind query string false "famiglia del finding"
// @Param workflow_id query int false "ID workflow"
// @Param run_id query int false "solo i finding trovati da questo run (finché ha l'output)"
// @Param search query string false "testo cercato in titolo, asset e key"
// @Param overdue query bool false "solo i finding aperti oltre la scadenza SLA"
// @Param tag query string false "tag esatto dell'host (GET /api/assets)"
// @Param owner query string false "proprietario esatto dell'host; - per gli host senza"
// @Param criticality query string false "criticità minima dell'host: low, medium, high, critical; - per gli host senza"
// @Param triage query string false "stato di triage; active senza rischi accettati e falsi positivi, suppressed solo quelli"
// @Param assignee query string false "assegnatario esatto; - per i finding senza"
// @Param expires_within query int false "solo i rischi accettati che scadono entro tanti giorni (1-366)"
// @Param page query int false "pagina, da 1"
// @Param size query int false "elementi per pagina (default 50, massimo 500)"
// @Success 200 {object} dto.FindingPage
// @Router /findings [get]
func (f *FindingController) ListFindings(c *gin.Context) {
	filter, ok := filterOrBadRequest(c, f.store)
	if !ok {
		return
	}
	page, err := f.store.List(filter)
	if err != nil {
		internalError(c, err, "lettura finding fallita")
		return
	}
	c.JSON(http.StatusOK, page)
}

// ListHosts raggruppa i finding per host, dal più a rischio (gravità
// massima, poi numero di finding). Valgono i filtri della lista.
// @Summary Finding raggruppati per host
// @Tags findings
// @Produce json
// @Param status query string false "open (default), resolved o all"
// @Param severity query string false "gravità minima: info, low, medium, high, critical"
// @Param host query string false "host esatto; - per i finding senza host"
// @Param kind query string false "famiglia del finding"
// @Param workflow_id query int false "ID workflow"
// @Param run_id query int false "solo i finding trovati da questo run (finché ha l'output)"
// @Param search query string false "testo cercato in titolo, asset e key"
// @Param overdue query bool false "solo i finding aperti oltre la scadenza SLA"
// @Param tag query string false "tag esatto dell'host (GET /api/assets)"
// @Param owner query string false "proprietario esatto dell'host; - per gli host senza"
// @Param criticality query string false "criticità minima dell'host: low, medium, high, critical; - per gli host senza"
// @Param triage query string false "stato di triage; active senza rischi accettati e falsi positivi, suppressed solo quelli"
// @Param assignee query string false "assegnatario esatto; - per i finding senza"
// @Param page query int false "pagina, da 1"
// @Param size query int false "host per pagina (default 50, massimo 500)"
// @Success 200 {object} dto.HostPage
// @Router /findings/hosts [get]
func (f *FindingController) ListHosts(c *gin.Context) {
	filter, ok := filterOrBadRequest(c, f.store)
	if !ok {
		return
	}
	page, err := f.store.Hosts(filter)
	if err != nil {
		internalError(c, err, "lettura host dei finding fallita")
		return
	}
	c.JSON(http.StatusOK, page)
}

// Trend restituisce l'andamento dei finding aperti, giorno per giorno.
// Valgono i filtri della lista tranne status e overdue: lo stato di ogni
// giorno si ricostruisce da first_seen e resolved_at (vedi approximation).
// @Summary Andamento dei finding aperti
// @Tags findings
// @Produce json
// @Param days query int false "giorni all'indietro (default 30; oltre 365 vale 365): days+1 punti, fino a oggi"
// @Param severity query string false "gravità minima: info, low, medium, high, critical"
// @Param host query string false "host esatto; - per i finding senza host"
// @Param kind query string false "famiglia del finding"
// @Param workflow_id query int false "ID workflow"
// @Param run_id query int false "solo i finding trovati da questo run (finché ha l'output)"
// @Param tag query string false "tag esatto dell'host (GET /api/assets)"
// @Param owner query string false "proprietario esatto dell'host; - per gli host senza"
// @Param criticality query string false "criticità minima dell'host: low, medium, high, critical; - per gli host senza"
// @Success 200 {object} dto.FindingTrend
// @Router /findings/trend [get]
func (f *FindingController) Trend(c *gin.Context) {
	filter, ok := filterOrBadRequest(c, f.store)
	if !ok {
		return
	}
	days := findings.DefaultTrendDays
	if s := c.Query("days"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "days deve essere un intero positivo"})
			return
		}
		// Come size nella lista: oltre il massimo si riduce, non si rifiuta.
		days = min(n, findings.MaxTrendDays)
	}
	resp, err := f.store.Trend(filter, days)
	if err != nil {
		internalError(c, err, "lettura dell'andamento dei finding fallita")
		return
	}
	c.JSON(http.StatusOK, resp)
}
