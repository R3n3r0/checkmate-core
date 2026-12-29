package controller

import (
	"errors"
	"go-va-continous-scanner/services/flow"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ListNodeStates elenca gli stati persistenti dei nodi di un workflow.
// @Summary Stato persistente dei nodi
// @Tags workflows
// @Produce json
// @Param id path int true "ID workflow"
// @Success 200 {array} dto.NodeStateDTO
// @Router /workflows/{id}/state [get]
func (w *WorkflowController) ListNodeStates(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	resp, err := w.service.StatiNodi(uint(id))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Workflow not found"})
			return
		}
		internalError(c, err, "lettura dello stato dei nodi fallita")
		return
	}
	c.JSON(http.StatusOK, resp)
}

// ResetNodeState azzera lo stato persistente di un nodo.
// @Summary Azzera lo stato di un nodo
// @Tags workflows
// @Param id path int true "ID workflow"
// @Param nodeId path int true "ID nodo"
// @Success 204 "No Content"
// @Router /workflows/{id}/state/{nodeId} [delete]
func (w *WorkflowController) ResetNodeState(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	nodo, err2 := strconv.Atoi(c.Param("nodeId"))
	if err != nil || err2 != nil || id <= 0 || nodo <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	if err := w.service.AzzeraStato(uint(id), uint(nodo)); err != nil {
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "Workflow not found"})
		case errors.Is(err, flow.ErrStatoNonTrovato):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		default:
			internalError(c, err, "azzeramento dello stato fallito")
		}
		return
	}
	c.Status(http.StatusNoContent)
}
