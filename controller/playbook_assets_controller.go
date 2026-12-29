package controller

import (
	"errors"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/services/flow"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// RunOnAssets lancia in background un run per ogni asset confermato scelto.
// @Summary Esegui un workflow su un gruppo di asset
// @Tags workflows
// @Accept json
// @Produce json
// @Param id path int true "ID workflow"
// @Param body body dto.AssetRunRequest true "Parametri e selettore degli asset"
// @Success 202 {object} dto.AssetRunResponse
// @Router /workflows/{id}/run-assets [post]
func (p *PlaybookController) RunOnAssets(c *gin.Context) {
	id, ok := idWorkflow(c)
	if !ok {
		return
	}
	var req dto.AssetRunRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": `il body deve essere {"params": {...}, "assets": {"param": ...}}`})
		return
	}
	out, err := p.scheduler.RunSuAsset(id, req.Params, req.Assets, lancioDi(c))
	if err != nil {
		var pe *flow.ParametriError
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "Workflow not found"})
		case errors.Is(err, flow.ErrLottoInCorso):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		case errors.As(err, &pe):
			c.JSON(http.StatusBadRequest, gin.H{"error": pe.Motivo})
		default:
			internalError(c, err, "esecuzione sugli asset fallita")
		}
		return
	}
	c.JSON(http.StatusAccepted, out)
}

// StopRunOnAssets ferma l'esecuzione sugli asset in corso: i run in corso
// si interrompono, quelli in coda non partono.
// @Summary Ferma l'esecuzione sugli asset
// @Tags workflows
// @Param id path int true "ID workflow"
// @Success 204
// @Router /workflows/{id}/run-assets [delete]
func (p *PlaybookController) StopRunOnAssets(c *gin.Context) {
	id, ok := idWorkflow(c)
	if !ok {
		return
	}
	if !p.scheduler.StopSuAsset(id) {
		c.JSON(http.StatusNotFound, gin.H{"error": "nessuna esecuzione sugli asset in corso"})
		return
	}
	c.Status(http.StatusNoContent)
}
