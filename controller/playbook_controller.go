package controller

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/services/flow"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// PlaybookController espone i workflow come playbook: export, import,
// versioni ed esecuzione su un gruppo di asset.
type PlaybookController struct {
	service   *flow.Service
	scheduler *flow.Scheduler
	guard     middleware.Config
}

func NewPlaybookController(service *flow.Service, scheduler *flow.Scheduler, guard middleware.Config) *PlaybookController {
	return &PlaybookController{service: service, scheduler: scheduler, guard: guard}
}

func idWorkflow(c *gin.Context) (uint, bool) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return 0, false
	}
	return uint(id), true
}

// nomeFile è il nome del file di un workflow esportato: il nome del
// workflow con soli caratteri sicuri in un header.
var nonSicuri = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func nomeFile(nome string) string {
	n := strings.Trim(nonSicuri.ReplaceAllString(nome, "-"), "-.")
	if n == "" {
		n = "workflow"
	}
	if len(n) > 80 {
		n = n[:80]
	}
	return n + ".workflow.json"
}

// ExportWorkflow scarica un workflow come playbook.
// @Summary Esporta un workflow
// @Tags workflows
// @Produce json
// @Param id path int true "ID workflow"
// @Success 200 {object} dto.WorkflowExport
// @Router /workflows/{id}/export [get]
func (p *PlaybookController) ExportWorkflow(c *gin.Context) {
	id, ok := idWorkflow(c)
	if !ok {
		return
	}
	out, err := p.service.Export(id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Workflow not found"})
			return
		}
		internalError(c, err, "export workflow fallito")
		return
	}
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, nomeFile(out.Name)))
	c.JSON(http.StatusOK, out)
}

// ImportWorkflow crea un workflow da un playbook esportato.
// @Summary Importa un workflow
// @Tags workflows
// @Accept json
// @Produce json
// @Param workflow body dto.WorkflowExport true "Workflow esportato"
// @Param team query string false "Team del workflow importato (vuoto = comune)"
// @Success 201 {object} dto.WorkflowResponse
// @Router /workflows/import [post]
func (p *PlaybookController) ImportWorkflow(c *gin.Context) {
	var in dto.WorkflowExport
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "il body deve essere un workflow esportato (JSON)"})
		return
	}
	// Il playbook non porta il team: lo dice ?team=, altrimenti quello di
	// default di chi importa.
	var richiesto *string
	if t, ok := c.GetQuery("team"); ok {
		richiesto = &t
	}
	team, ok := teamScelto(c, richiesto, true)
	if !ok {
		return
	}
	resp, err := p.service.ImportIn(&in, attoreDi(c, p.guard), team)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, resp)
}
