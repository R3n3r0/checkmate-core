package controller

import (
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model/filters"
	"go-va-continous-scanner/services/host"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
)

type HostController struct {
	HostService host.HostService
}

func NewHostController(hostService host.HostService) *HostController {
	return &HostController{HostService: hostService}
}

// GetAllHost per ottenere gli host con filtri
// @Summary Ottieni gli host
// @Description Recupera gli host applicando i filtri
// @Tags hosts
// @Accept json
// @Produce json
// @Param ip query string false "Indirizzo IP"
// @Param alias query string false "Alias dell'host"
// @Param created_at query string false "Data di creazione (YYYY-MM-DD)"
// @Param updated_at query string false "Data di aggiornamento (YYYY-MM-DD)"
// @Param sort_by query string false "Campo per ordinamento"
// @Param sort_order query string false "Ordine di ordinamento (asc/desc)"
// @Param page query int false "numero di pagina"
// @Param size query int false "elementi per pagina"
// @Param search query string false "ricerca full text"
// @Success 200 {array} dto.HostResponseDTO
// @Failure 400 {object} gin.H{"error": "bad request"}
// @Failure 500 {object} gin.H{"error": "internal server error"}
// @Router /hosts [get]
func (h *HostController) GetAllHost(c *gin.Context) {
	var filter dto.HostFilterRequest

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

	// Recupera gli Host applicando i filtri
	hosts, err := h.HostService.GetHosts(filters.HostFilter{
		IP:        filter.IP,
		Alias:     filter.Alias,
		CreatedAt: filter.CreatedAt,
		UpdatedAt: filter.UpdatedAt,
		SortBy:    filter.SortBy,
		SortOrder: filter.SortOrder,
		Page:      filter.Page,
		Size:      filter.Size,
		Search:    filter.Search,
	})
	if err != nil {
		internalError(c, err, "error getting hosts")
		return
	}

	// Restituisci la lista degli host
	c.JSON(http.StatusOK, hosts)
}

// GetHost ottiene un singolo host tramite ID
// @Summary Ottieni host per ID
// @Description Restituisce un host specifico tramite il suo ID
// @Tags hosts
// @Accept json
// @Produce json
// @Param id path int true "ID dell'host"
// @Success 200 {object} dto.HostResponseDTO
// @Failure 400 {object} gin.H{"error": "Invalid ID"}
// @Failure 404 {object} gin.H{"error": "Host not found"}
// @Failure 500 {object} gin.H{"error": "Internal server error"}
// @Router /hosts/{id} [get]
func (h *HostController) GetHost(c *gin.Context) {
	// Estrai l'ID dal parametro della richiesta
	idParam := c.Param("id")
	id, err := strconv.Atoi(idParam)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	// Chiama il servizio per ottenere l'hostResponse
	hostResponse, err := h.HostService.GetHostByID(uint(id))
	if err != nil {
		// Gestione degli errori di record non trovato
		c.JSON(http.StatusNotFound, gin.H{"error": "Host not found"})
		return
	}
	c.JSON(http.StatusOK, hostResponse)

}
