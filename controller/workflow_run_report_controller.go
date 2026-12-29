package controller

import (
	"errors"
	"go-va-continous-scanner/services/flow"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// GetRunSummary restituisce il riepilogo di un run: i finding di tutti i
// nodi messi insieme, cosa il run ha cambiato nello storico, i nodi per
// esito e, finché l'output c'è, l'elenco dei finding del run.
// @Summary Riepilogo di un run
// @Tags workflows
// @Produce json
// @Param runId path int true "ID run"
// @Success 200 {object} dto.RunSummaryResponse
// @Router /runs/{runId}/summary [get]
func (w *WorkflowController) GetRunSummary(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("runId"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	out, err := w.service.RiepilogoRun(uint(id))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Run not found"})
			return
		}
		internalError(c, err, "riepilogo del run fallito")
		return
	}
	c.JSON(http.StatusOK, out)
}

// CompareRuns confronta due run: finding comparsi, spariti e cambiati dal
// run base al run target, e i nodi affiancati.
// @Summary Confronta due run
// @Tags workflows
// @Produce json
// @Param base query int true "Run di partenza"
// @Param target query int true "Run da confrontare"
// @Success 200 {object} dto.RunComparison
// @Router /runs/compare [get]
func (w *WorkflowController) CompareRuns(c *gin.Context) {
	base, err1 := strconv.Atoi(c.Query("base"))
	target, err2 := strconv.Atoi(c.Query("target"))
	if err1 != nil || err2 != nil || base <= 0 || target <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "servono base e target, gli ID di due run"})
		return
	}
	out, err := w.service.ConfrontaRun(uint(base), uint(target))
	if err != nil {
		var ce *flow.ConfrontoError
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "Run not found"})
		case errors.As(err, &ce):
			c.JSON(http.StatusConflict, gin.H{"error": ce.Motivo})
		default:
			internalError(c, err, "confronto dei run fallito")
		}
		return
	}
	c.JSON(http.StatusOK, out)
}
