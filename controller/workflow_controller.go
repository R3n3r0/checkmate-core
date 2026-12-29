package controller

import (
	"errors"
	"net/http"
	"strconv"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/services/flow"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// WorkflowController espone la gestione e l'esecuzione dei workflow (il flow
// tipo n8n) via HTTP.
type WorkflowController struct {
	service *flow.Service
	// guard identifica chi salva una versione del workflow.
	guard middleware.Config
	// ingaggi risolve l'ingaggio a cui un run si lega al lancio (ingaggio_id
	// del body, lancioLegato); nil se gli ingaggi non sono collegati (un
	// lancio con ingaggio_id è allora rifiutato, fail-closed).
	ingaggi IngaggiPerLancio
}

func NewWorkflowController(service *flow.Service, guard middleware.Config) *WorkflowController {
	return &WorkflowController{service: service, guard: guard}
}

// UsaIngaggi collega lo store degli ingaggi (engagementstore), così un run
// lanciato con ingaggio_id vi si lega (docs/DESIGN-AUDIT-PRODOTTO.md §1.6). Lo
// chiama l'avvio dopo aver creato lo store, come UsaIngaggi/UsaPolicy del flow.
func (w *WorkflowController) UsaIngaggi(ingaggi IngaggiPerLancio) {
	w.ingaggi = ingaggi
}

// CreateWorkflow crea un workflow con nodi ed edge.
// @Summary Crea un workflow
// @Tags workflows
// @Accept json
// @Produce json
// @Param workflow body dto.WorkflowCreateRequest true "Workflow"
// @Success 201 {object} dto.WorkflowResponse
// @Router /workflows [post]
func (w *WorkflowController) CreateWorkflow(c *gin.Context) {
	var req dto.WorkflowCreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	team, ok := teamScelto(c, req.Team, true)
	if !ok {
		return
	}
	req.Team = team
	resp, err := w.service.CreateDa(&req, attoreDi(c, w.guard))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, resp)
}

// GetWorkflow restituisce un workflow con la sua topologia.
// @Summary Ottieni un workflow
// @Tags workflows
// @Produce json
// @Param id path int true "ID workflow"
// @Success 200 {object} dto.WorkflowResponse
// @Router /workflows/{id} [get]
func (w *WorkflowController) GetWorkflow(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	resp, err := w.service.Get(uint(id))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Workflow not found"})
		return
	}
	c.JSON(http.StatusOK, resp)
}

// ListWorkflows elenca i workflow salvati.
// @Summary Elenca i workflow
// @Tags workflows
// @Produce json
// @Success 200 {array} dto.WorkflowSummary
// @Router /workflows [get]
func (w *WorkflowController) ListWorkflows(c *gin.Context) {
	resp, err := w.service.ListPer(middleware.AccessoOf(c))
	if err != nil {
		internalError(c, err, "lettura workflow fallita")
		return
	}
	c.JSON(http.StatusOK, resp)
}

// UpdateWorkflow sostituisce nome e topologia di un workflow.
// @Summary Aggiorna un workflow
// @Tags workflows
// @Accept json
// @Produce json
// @Param id path int true "ID workflow"
// @Param workflow body dto.WorkflowUpdateRequest true "Workflow"
// @Success 200 {object} dto.WorkflowResponse
// @Router /workflows/{id} [put]
func (w *WorkflowController) UpdateWorkflow(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	var req dto.WorkflowUpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	// Il team di oggi lo ha già controllato PerimetroTeam; quello nuovo
	// deve essere uno che chi salva gestisce.
	team, ok := teamScelto(c, req.Team, false)
	if !ok {
		return
	}
	req.Team = team
	resp, err := w.service.UpdateDa(uint(id), &req, attoreDi(c, w.guard))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Workflow not found"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, resp)
}

// SetWorkflowEnabled abilita o disabilita un workflow senza toccarne nodi ed
// edge. Un workflow disabilitato non parte dai trigger cron; si può ancora
// eseguire a mano.
// @Summary Abilita o disabilita un workflow
// @Tags workflows
// @Accept json
// @Produce json
// @Param id path int true "ID workflow"
// @Param body body dto.WorkflowEnabledRequest true "Flag"
// @Success 200 {object} dto.WorkflowResponse
// @Router /workflows/{id}/enabled [put]
func (w *WorkflowController) SetWorkflowEnabled(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	var req dto.WorkflowEnabledRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "il body deve essere {\"enabled\": true|false}"})
		return
	}
	resp, err := w.service.SetEnabled(uint(id), *req.Enabled)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Workflow not found"})
			return
		}
		internalError(c, err, "aggiornamento del flag enabled fallito")
		return
	}
	c.JSON(http.StatusOK, resp)
}

// DeleteWorkflow elimina un workflow con topologia, trigger e storico run.
// @Summary Elimina un workflow
// @Tags workflows
// @Param id path int true "ID workflow"
// @Success 204 "No Content"
// @Router /workflows/{id} [delete]
func (w *WorkflowController) DeleteWorkflow(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	if err := w.service.Delete(uint(id)); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Workflow not found"})
			return
		}
		internalError(c, err, "eliminazione workflow fallita")
		return
	}
	c.Status(http.StatusNoContent)
}
