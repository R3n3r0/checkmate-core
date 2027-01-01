package controller

import (
	"net/http"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/services/catalog"
	"go-va-continous-scanner/services/flow"

	"github.com/gin-gonic/gin"
)

// CatalogController espone il Workflow Hub: l'elenco dei playbook disponibili e
// l'installazione di uno nei workflow dell'utente. L'installazione riusa lo
// stesso import dei playbook esportati (flow.Service.ImportIn): un playbook del
// catalogo è un WorkflowExport come gli altri.
type CatalogController struct {
	catalog *catalog.Service
	flow    *flow.Service
	guard   middleware.Config
}

func NewCatalogController(cat *catalog.Service, flowService *flow.Service, guard middleware.Config) *CatalogController {
	return &CatalogController{catalog: cat, flow: flowService, guard: guard}
}

// ListCatalog elenca i playbook disponibili nell'Hub.
// @Summary Elenca il catalogo dei playbook
// @Tags catalog
// @Produce json
// @Success 200 {object} dto.CatalogListResponse
// @Router /catalog [get]
func (cc *CatalogController) ListCatalog(c *gin.Context) {
	c.JSON(http.StatusOK, dto.CatalogListResponse{Entries: cc.catalog.List()})
}

// InstallFromCatalog crea un workflow dal playbook indicato.
// @Summary Installa un playbook del catalogo
// @Tags catalog
// @Produce json
// @Param id path string true "ID del playbook"
// @Param team query string false "Team del workflow creato (vuoto = comune)"
// @Success 201 {object} dto.WorkflowResponse
// @Router /catalog/{id}/install [post]
func (cc *CatalogController) InstallFromCatalog(c *gin.Context) {
	wf, ok := cc.catalog.Get(c.Param("id"))
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "Playbook not found"})
		return
	}
	// Come nell'import manuale: il team lo dice ?team=, altrimenti il default di
	// chi installa.
	var richiesto *string
	if t, ok := c.GetQuery("team"); ok {
		richiesto = &t
	}
	team, ok := teamScelto(c, richiesto, true)
	if !ok {
		return
	}
	resp, err := cc.flow.ImportIn(wf, attoreDi(c, cc.guard), team)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, resp)
}
