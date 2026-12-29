package controller

import (
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model/filters"
	"go-va-continous-scanner/services/port_enable"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
)

type PortEnableController struct {
	portEnableService port_enable.PortEnableService
}

func NewPortEnableController(portEnableService port_enable.PortEnableService) *PortEnableController {
	return &PortEnableController{portEnableService: portEnableService}
}

// GetAllPortEnable per ottenere gli PortEnable con filtri
// @Summary Ottieni gli PortEnable
// @Description Recupera gli PortEnable applicando i filtri
// @Tags PortEnables
// @Accept json
// @Produce json
// @Param port query int false "port number"
// @Param host_id query int false "host id "
// @Param service_id query int false "service id "
// @Param created_at query string false "Data di creazione (YYYY-MM-DD)"
// @Param updated_at query string false "Data di aggiornamento (YYYY-MM-DD)"
// @Param sort_by query string false "Campo per ordinamento"
// @Param sort_order query string false "Ordine di ordinamento (asc/desc)"
// @Param page query int false "numero di pagina"
// @Param size query int false "elementi per pagina"
// @Param search query string false "ricerca full text"
// @Success 200 {array} dto.PortEnableResponseDTO
// @Failure 400 {object} gin.H{"error": "bad request"}
// @Failure 500 {object} gin.H{"error": "internal server error"}
// @Router /port-enables [get]
func (h *PortEnableController) GetAllPortEnable(c *gin.Context) {
	var filter dto.PortEnableFilterRequest

	// Bind dei parametri di query alla struttura dei filtri
	if err := c.ShouldBindQuery(&filter); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Converti i campi di data da string a time.Time se forniti
	if filter.CreatedAt != nil {
		createdAt, err := time.Parse("2006-01-02", c.Query("created_at"))
		if err == nil {
			filter.CreatedAt = &createdAt
		}
	}
	if filter.UpdatedAt != nil {
		updatedAt, err := time.Parse("2006-01-02", c.Query("updated_at"))
		if err == nil {
			filter.UpdatedAt = &updatedAt
		}
	}

	// Recupera gli PortEnable applicando i filtri
	PortEnables, err := h.portEnableService.GetPortEnables(filters.PortEnableFilter{
		Port:      filter.Port,
		ServiceID: filter.ServiceID,
		HostID:    filter.HostID,
		CreatedAt: filter.CreatedAt,
		UpdatedAt: filter.UpdatedAt,
		SortBy:    filter.SortBy,
		SortOrder: filter.SortOrder,
		Page:      filter.Page,
		Size:      filter.Size,
		Search:    filter.Search,
	})
	if err != nil {
		internalError(c, err, "error getting PortEnables")
		return
	}

	// Restituisci la lista degli PortEnable
	c.JSON(http.StatusOK, PortEnables)
}

// GetPortEnable ottiene un singolo PortEnable tramite ID
// @Summary Ottieni PortEnable per ID
// @Description Restituisce un PortEnable specifico tramite il suo ID
// @Tags PortEnables
// @Accept json
// @Produce json
// @Param id path int true "ID dell'PortEnable"
// @Success 200 {object} dto.PortEnableResponseDTO
// @Failure 400 {object} gin.H{"error": "Invalid ID"}
// @Failure 404 {object} gin.H{"error": "PortEnable not found"}
// @Failure 500 {object} gin.H{"error": "Internal server error"}
// @Router /port-enables/{id} [get]
func (h *PortEnableController) GetPortEnable(c *gin.Context) {
	// Estrai l'ID dal parametro della richiesta
	idParam := c.Param("id")
	id, err := strconv.Atoi(idParam)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	// Chiama il servizio per ottenere l'PortEnableResponse
	PortEnableResponse, err := h.portEnableService.GetPortEnableByID(uint(id))
	if err != nil {
		// Gestione degli errori di record non trovato
		c.JSON(http.StatusNotFound, gin.H{"error": "PortEnable not found"})
		return
	}
	c.JSON(http.StatusOK, PortEnableResponse)

}
