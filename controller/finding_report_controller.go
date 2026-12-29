package controller

import (
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/services/findings"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
)

// ListEvents restituisce gli ultimi eventi dei finding, dal più recente.
// @Summary Eventi dei finding
// @Tags findings
// @Produce json
// @Param workflow_id query int false "ID workflow"
// @Param since query string false "solo eventi da questo istante (RFC3339)"
// @Param limit query int false "massimo eventi (default 100, massimo 1000)"
// @Success 200 {array} dto.FindingEventDTO
// @Router /findings/events [get]
func (f *FindingController) ListEvents(c *gin.Context) {
	var workflowID uint64
	if s := c.Query("workflow_id"); s != "" {
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "workflow_id deve essere un intero positivo"})
			return
		}
		workflowID = n
	}
	var since *time.Time
	if s := c.Query("since"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "since deve essere una data RFC3339"})
			return
		}
		since = &t
	}
	limit := findings.DefaultEventsLimit
	if s := c.Query("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "limit deve essere un intero positivo"})
			return
		}
		limit = n
	}
	events, err := f.store.EventsPer(uint(workflowID), since, limit, accessoFiltro(c))
	if err != nil {
		internalError(c, err, "lettura eventi dei finding fallita")
		return
	}
	c.JSON(http.StatusOK, events)
}

// ExportCSV esporta i finding in CSV, con gli stessi filtri della lista.
// @Summary Export CSV dei finding
// @Tags findings
// @Produce text/csv
// @Success 200 {string} string "CSV"
// @Router /findings/export.csv [get]
func (f *FindingController) ExportCSV(c *gin.Context) {
	filter, ok := filterOrBadRequest(c, f.store)
	if !ok {
		return
	}
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", `attachment; filename="findings.csv"`)
	c.Status(http.StatusOK)
	// Lo stato è già partito: se la lettura si interrompe a metà resta solo
	// il log, e il client riceve un CSV troncato.
	if err := f.store.WriteCSV(c.Writer, filter); err != nil {
		logger.LogErrorWithLine(err, "export CSV dei finding interrotto")
	}
}

// Summary restituisce il riepilogo per la pagina iniziale della console.
// @Summary Riepilogo della dashboard
// @Tags dashboard
// @Produce json
// @Success 200 {object} dto.DashboardSummary
// @Router /dashboard/summary [get]
func (f *FindingController) Summary(c *gin.Context) {
	resp, err := f.store.SummaryPer(len(f.registry.List()), accessoFiltro(c))
	if err != nil {
		internalError(c, err, "riepilogo della dashboard fallito")
		return
	}
	c.JSON(http.StatusOK, resp)
}
