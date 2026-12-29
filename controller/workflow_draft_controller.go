package controller

import (
	"context"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/services/nlbuilder"
)

// WorkflowDraftController espone nl-workflow-builder: la bozza di un
// workflow da una descrizione in linguaggio naturale. Non salva nulla: la
// bozza torna alla console, che la mostra nell'editor.
type WorkflowDraftController struct {
	builder *nlbuilder.Builder
}

func NewWorkflowDraftController(b *nlbuilder.Builder) *WorkflowDraftController {
	return &WorkflowDraftController{builder: b}
}

// DraftWorkflow propone un workflow (nodi, edge, cron) dalla descrizione.
// @Summary Bozza di workflow da linguaggio naturale
// @Tags workflows
// @Accept json
// @Produce json
// @Param body body nlbuilder.Richiesta true "Descrizione"
// @Success 200 {object} nlbuilder.Bozza
// @Router /workflows/draft [post]
func (w *WorkflowDraftController) DraftWorkflow(c *gin.Context) {
	var req nlbuilder.Richiesta
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "body non valido: atteso {\"prompt\": \"...\"}"})
		return
	}
	bz, err := w.builder.Proponi(c.Request.Context(), req.Prompt)
	switch {
	case err == nil:
		c.JSON(http.StatusOK, bz)
	case errors.Is(err, nlbuilder.ErrRichiesta):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, nlbuilder.ErrOccupato):
		c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
	case errors.Is(err, nlbuilder.ErrLLM):
		// Il messaggio è già ripulito (niente chiave né URL completa).
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		c.JSON(http.StatusGatewayTimeout, gin.H{"error": "generazione della bozza interrotta o scaduta"})
	default:
		logger.LogErrorWithLine(err, "bozza del workflow")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
	}
}
