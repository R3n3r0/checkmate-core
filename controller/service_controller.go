package controller

import (
	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model/filters"
	"go-va-continous-scanner/services/port_service"
	"net/http"
	"strconv"
	"time"
)

type ServiceController struct {
	ServiceService port_service.ServiceService
}

func NewServiceController(ServiceService port_service.ServiceService) *ServiceController {
	return &ServiceController{ServiceService: ServiceService}
}

// GetAllService per ottenere gli Service con filtri
// @Summary Ottieni gli Service
// @Description Recupera gli Service applicando i filtri
// @Tags Services
// @Accept json
// @Produce json
// @Param name query string false "name serviceP"
// @Param created_at query string false "Data di creazione (YYYY-MM-DD)"
// @Param updated_at query string false "Data di aggiornamento (YYYY-MM-DD)"
// @Param sort_by query string false "Campo per ordinamento"
// @Param sort_order query string false "Ordine di ordinamento (asc/desc)"
// @Param page query int false "numero di pagina"
// @Param size query int false "elementi per pagina"
// @Param search query string false "ricerca full text"
// @Success 200 {array} dto.ServiceResponseDTO
// @Failure 400 {object} gin.H{"error": "bad request"}
// @Failure 500 {object} gin.H{"error": "internal server error"}
// @Router /services [get]
func (h *ServiceController) GetAllService(c *gin.Context) {
	var filter dto.ServiceFilterRequest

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

	// Recupera gli Service applicando i filtri
	Services, err := h.ServiceService.GetServices(filters.ServiceFilter{
		Name:      filter.Name,
		CreatedAt: filter.CreatedAt,
		UpdatedAt: filter.UpdatedAt,
		SortBy:    filter.SortBy,
		SortOrder: filter.SortOrder,
		Page:      filter.Page,
		Size:      filter.Size,
		Search:    filter.Search,
	})
	if err != nil {
		internalError(c, err, "error getting Services")
		return
	}

	// Restituisci la lista degli Service
	c.JSON(http.StatusOK, Services)
}

// GetService ottiene un singolo Service tramite ID
// @Summary Ottieni Service per ID
// @Description Restituisce un Service specifico tramite il suo ID
// @Tags Services
// @Accept json
// @Produce json
// @Param id path int true "ID dell'Service"
// @Success 200 {object} dto.ServiceResponseDTO
// @Failure 400 {object} gin.H{"error": "Invalid ID"}
// @Failure 404 {object} gin.H{"error": "Service not found"}
// @Failure 500 {object} gin.H{"error": "Internal server error"}
// @Router /services/{id} [get]
func (h *ServiceController) GetService(c *gin.Context) {
	// Estrai l'ID dal parametro della richiesta
	idParam := c.Param("id")
	id, err := strconv.Atoi(idParam)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	// Chiama il servizio per ottenere l'ServiceResponse
	ServiceResponse, err := h.ServiceService.GetServiceByID(uint(id))
	if err != nil {
		// Gestione degli errori di record non trovato
		c.JSON(http.StatusNotFound, gin.H{"error": "Service not found"})
		return
	}
	c.JSON(http.StatusOK, ServiceResponse)

}

// CreateService Endpoint per aggiungere un nuovo Service
// @Summary Aggiungi un nuovo Service
// @Description Crea un nuovo Service nel sistema
// @Tags Services
// @Accept json
// @Produce json
// @Param Service body dto.ServiceRequestDTO true "Service da aggiungere"
// @Success 201 {object} dto.ServiceResponseDTO
// @Failure 400 {object} gin.H{"error": "bad request"}
// @Failure 500 {object} gin.H{"error": "internal server error"}
// @Router /services/ [post]
func (h *ServiceController) CreateService(c *gin.Context) {
	var newService dto.ServiceRequestDTO
	if err := c.ShouldBindJSON(&newService); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	ServiceResponse, err := h.ServiceService.AddService(&newService)
	if err != nil {
		internalError(c, err, "operazione sul database fallita")
		return
	}
	c.JSON(http.StatusCreated, ServiceResponse)
}

// DeleteService elimina un Service tramite ID
// @Summary Elimina un Service per ID
// @Description Elimina un Service specifico tramite il suo ID
// @Tags Services
// @Accept json
// @Produce json
// @Param id path int true "ID dell'Service"
// @Success 204 "No Content"
// @Failure 400 {object} gin.H{"error": "Invalid ID"}
// @Failure 404 {object} gin.H{"error": "Service not found"}
// @Failure 500 {object} gin.H{"error": "Internal server error"}
// @Router /services/{id} [delete]
func (h *ServiceController) DeleteService(c *gin.Context) {
	idParam := c.Param("id")
	id, err := strconv.Atoi(idParam)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	// Chiama il servizio per eliminare l'Service
	if err := h.ServiceService.DeleteService(uint(id)); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Service not found"})
		return
	}
	// Risposta 204 No Content, indica successo senza contenuto
	c.Status(http.StatusNoContent)
}

// UpdateService aggiorna un Service esistente
// @Summary Aggiorna un Service per ID
// @Description Aggiorna i dettagli di un Service specifico tramite ID
// @Tags Services
// @Accept json
// @Produce json
// @Param id path int true "ID dell'Service"
// @Param Service body dto.ServiceRequestUpdateDTO true "Service da aggiornare"
// @Success 200 {object} dto.ServiceResponseDTO
// @Failure 400 {object} gin.H{"error": "Invalid ID or request body"}
// @Failure 404 {object} gin.H{"error": "Service not found"}
// @Failure 500 {object} gin.H{"error": "Internal server error"}
// @Router /services/{id} [put]
func (h *ServiceController) UpdateService(c *gin.Context) {
	idParam := c.Param("id")
	id, err := strconv.Atoi(idParam)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	// Bind dei dati JSON a ServiceRequestDTO
	var ServiceRequest dto.ServiceRequestUpdateDTO
	if err := c.ShouldBindJSON(&ServiceRequest); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	// Aggiorna l'Service tramite il servizio
	if err := h.ServiceService.UpdateService(uint(id), &ServiceRequest); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Service not found"})
		return
	}
	// Recupera l'Service aggiornato per la risposta
	updatedService, _ := h.ServiceService.GetServiceByID(uint(id))
	c.JSON(http.StatusOK, updatedService)
}
