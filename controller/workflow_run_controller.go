package controller

import (
	"errors"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/services/flow"
	"go-va-continous-scanner/services/runctx"
	"io"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ListRuns restituisce lo storico esecuzioni di un workflow.
// @Summary Storico esecuzioni di un workflow
// @Tags workflows
// @Produce json
// @Param id path int true "ID workflow"
// @Param limit query int false "Run per pagina (default 200, massimo 1000)"
// @Param before query int false "Solo i run con ID minore (pagina successiva)"
// @Success 200 {array} dto.RunSummary
// @Router /workflows/{id}/runs [get]
func (w *WorkflowController) ListRuns(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	limite, prima := 0, 0
	if v := c.Query("limit"); v != "" {
		if limite, err = strconv.Atoi(v); err != nil || limite <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "limit deve essere un intero positivo"})
			return
		}
	}
	if v := c.Query("before"); v != "" {
		if prima, err = strconv.Atoi(v); err != nil || prima <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "before deve essere l'ID di un run"})
			return
		}
	}
	resp, err := w.service.ListRunsDa(uint(id), limite, uint(prima))
	if err != nil {
		internalError(c, err, "lettura storico run fallita")
		return
	}
	c.JSON(http.StatusOK, resp)
}

// GetRun restituisce il dettaglio di un'esecuzione.
// @Summary Dettaglio di un'esecuzione
// @Tags workflows
// @Produce json
// @Param runId path int true "ID run"
// @Success 200 {object} dto.RunResponse
// @Router /runs/{runId} [get]
func (w *WorkflowController) GetRun(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("runId"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	resp, err := w.service.GetRun(uint(id))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Run not found"})
		return
	}
	c.JSON(http.StatusOK, resp)
}

// ResumeRun riprende un run fallito o interrotto: crea un run nuovo che riusa
// gli esiti riusciti del precedente e riesegue il resto. 409 se il run non è
// fallito o se il grafo del workflow è cambiato da allora.
// @Summary Riprendi un'esecuzione fallita
// @Tags workflows
// @Produce json
// @Param runId path int true "ID run da riprendere"
// @Success 200 {object} dto.RunResponse
// @Failure 404 {object} map[string]string
// @Failure 409 {object} map[string]string
// @Router /runs/{runId}/resume [post]
func (w *WorkflowController) ResumeRun(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("runId"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	resp, err := w.service.Riprendi(conLancio(c), uint(id))
	if err != nil {
		var re *flow.RipresaError
		var pe *flow.ParametriError
		switch {
		case errors.As(err, &re):
			c.JSON(http.StatusConflict, gin.H{"error": re.Motivo})
		case errors.As(err, &pe):
			c.JSON(http.StatusConflict, gin.H{"error": pe.Motivo})
		case errors.Is(err, gorm.ErrRecordNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "Run not found"})
		default:
			internalError(c, err, "ripresa del run fallita")
		}
		return
	}
	c.JSON(http.StatusOK, resp)
}

// RunWorkflow esegue un workflow e restituisce l'esito con i risultati per nodo.
// Il body è facoltativo: {"params": {...}} con i valori dei parametri.
// @Summary Esegui un workflow
// @Tags workflows
// @Accept json
// @Produce json
// @Param id path int true "ID workflow"
// @Param body body dto.RunRequest false "Valori dei parametri"
// @Success 200 {object} dto.RunResponse
// @Router /workflows/{id}/run [post]
func (w *WorkflowController) RunWorkflow(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	var req dto.RunRequest
	if c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "il body deve essere {\"params\": {...}, \"ingaggio_id\": N}"})
			return
		}
	}
	// Se il run va legato a un ingaggio (ingaggio_id), lo si risolve ORA:
	// fail-closed se non è attivo o non è visibile a chi lancia, così non si
	// avvia un run che la policy fermerebbe comunque al primo nodo offensivo.
	lancio, err := lancioLegato(c, w.ingaggi, req.IngaggioID)
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	resp, err := w.service.RunConParametri(runctx.ConLancio(c.Request.Context(), lancio), uint(id), req.Params)
	if err != nil {
		var pe *flow.ParametriError
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "Workflow not found"})
			return
		case errors.As(err, &pe):
			c.JSON(http.StatusBadRequest, gin.H{"error": pe.Motivo})
			return
		}
		internalError(c, err, "esecuzione workflow fallita")
		return
	}
	c.JSON(http.StatusOK, resp)
}
