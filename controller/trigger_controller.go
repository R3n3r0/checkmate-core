package controller

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/services/flow"
)

// TriggerController espone la pianificazione dei workflow tramite trigger cron.
type TriggerController struct {
	scheduler *flow.Scheduler
}

func NewTriggerController(scheduler *flow.Scheduler) *TriggerController {
	return &TriggerController{scheduler: scheduler}
}

// CreateTrigger crea un trigger cron su un workflow.
// @Summary Crea un trigger su un workflow
// @Tags triggers
// @Accept json
// @Produce json
// @Param id path int true "ID workflow"
// @Param trigger body dto.TriggerCreateRequest true "Trigger"
// @Success 201 {object} dto.TriggerResponse
// @Router /workflows/{id}/triggers [post]
func (t *TriggerController) CreateTrigger(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	var req dto.TriggerCreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	// Chi crea il trigger risponde dei suoi run: non decide le richieste
	// che la policy apre per i loro nodi.
	trigger, err := t.scheduler.CreateTriggerCon(uint(id), req, richiedentiDella(c)...)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, dto.ToTriggerResponse(trigger))
}

// ListTriggers elenca i trigger di un workflow.
// @Summary Elenca i trigger di un workflow
// @Tags triggers
// @Produce json
// @Param id path int true "ID workflow"
// @Success 200 {array} dto.TriggerResponse
// @Router /workflows/{id}/triggers [get]
func (t *TriggerController) ListTriggers(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	triggers, err := t.scheduler.ListTriggers(uint(id))
	if err != nil {
		internalError(c, err, "operazione sul database fallita")
		return
	}
	out := make([]dto.TriggerResponse, 0, len(triggers))
	for i := range triggers {
		out = append(out, dto.ToTriggerResponse(&triggers[i]))
	}
	c.JSON(http.StatusOK, out)
}

// DeleteTrigger de-pianifica e rimuove un trigger.
// @Summary Elimina un trigger
// @Tags triggers
// @Param triggerId path int true "ID trigger"
// @Success 204 "No Content"
// @Router /triggers/{triggerId} [delete]
func (t *TriggerController) DeleteTrigger(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("triggerId"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	if err := t.scheduler.DeleteTrigger(uint(id)); err != nil {
		internalError(c, err, "operazione sul database fallita")
		return
	}
	c.Status(http.StatusNoContent)
}
