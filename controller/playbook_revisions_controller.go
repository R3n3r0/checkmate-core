package controller

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ListRevisions elenca le versioni di un workflow.
// @Summary Versioni di un workflow
// @Tags workflows
// @Produce json
// @Param id path int true "ID workflow"
// @Success 200 {array} dto.WorkflowRevisionSummary
// @Router /workflows/{id}/revisions [get]
func (p *PlaybookController) ListRevisions(c *gin.Context) {
	id, ok := idWorkflow(c)
	if !ok {
		return
	}
	out, err := p.service.Versioni(id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Workflow not found"})
			return
		}
		internalError(c, err, "lettura versioni fallita")
		return
	}
	c.JSON(http.StatusOK, out)
}

func versioneDi(c *gin.Context) (int, bool) {
	v, err := strconv.Atoi(c.Param("version"))
	if err != nil || v <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "versione non valida"})
		return 0, false
	}
	return v, true
}

// GetRevision ritorna una versione con il workflow com'era.
// @Summary Una versione di un workflow
// @Tags workflows
// @Produce json
// @Param id path int true "ID workflow"
// @Param version path int true "Versione"
// @Success 200 {object} dto.WorkflowRevisionResponse
// @Router /workflows/{id}/revisions/{version} [get]
func (p *PlaybookController) GetRevision(c *gin.Context) {
	id, ok := idWorkflow(c)
	if !ok {
		return
	}
	v, ok := versioneDi(c)
	if !ok {
		return
	}
	out, err := p.service.Versione(id, v)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "versione non trovata"})
			return
		}
		internalError(c, err, "lettura versione fallita")
		return
	}
	c.JSON(http.StatusOK, out)
}

// RestoreRevision riporta il workflow com'era in una versione.
// @Summary Ripristina una versione
// @Tags workflows
// @Produce json
// @Param id path int true "ID workflow"
// @Param version path int true "Versione"
// @Success 200 {object} dto.WorkflowResponse
// @Router /workflows/{id}/revisions/{version}/restore [post]
func (p *PlaybookController) RestoreRevision(c *gin.Context) {
	id, ok := idWorkflow(c)
	if !ok {
		return
	}
	v, ok := versioneDi(c)
	if !ok {
		return
	}
	out, err := p.service.Ripristina(id, v, attoreDi(c, p.guard))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "versione non trovata"})
			return
		}
		// La versione può non valere più: un plugin disinstallato, una
		// porta cambiata. La validazione dice cosa.
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, out)
}
