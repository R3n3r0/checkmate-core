package controller

import (
	"go-va-continous-scanner/dto"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
)

// CreateHost Endpoint per aggiungere un nuovo host
// @Summary Aggiungi un nuovo host
// @Description Crea un nuovo host nel sistema
// @Tags hosts
// @Accept json
// @Produce json
// @Param host body dto.HostRequestDTO true "Host da aggiungere"
// @Success 201 {object} dto.HostResponseDTO
// @Failure 400 {object} gin.H{"error": "bad request"}
// @Failure 500 {object} gin.H{"error": "internal server error"}
// @Router /hosts/ [post]
func (h *HostController) CreateHost(c *gin.Context) {
	var newHost dto.HostRequestDTO
	if err := c.ShouldBindJSON(&newHost); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	hostResponse, err := h.HostService.AddHost(&newHost)
	if err != nil {
		internalError(c, err, "operazione sul database fallita")
		return
	}
	c.JSON(http.StatusCreated, hostResponse)
}

// DeleteHost elimina un host tramite ID
// @Summary Elimina un host per ID
// @Description Elimina un host specifico tramite il suo ID
// @Tags hosts
// @Accept json
// @Produce json
// @Param id path int true "ID dell'host"
// @Success 204 "No Content"
// @Failure 400 {object} gin.H{"error": "Invalid ID"}
// @Failure 404 {object} gin.H{"error": "Host not found"}
// @Failure 500 {object} gin.H{"error": "Internal server error"}
// @Router /hosts/{id} [delete]
func (h *HostController) DeleteHost(c *gin.Context) {
	idParam := c.Param("id")
	id, err := strconv.Atoi(idParam)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	// Chiama il servizio per eliminare l'host
	if err := h.HostService.DeleteHost(uint(id)); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Host not found"})
		return
	}
	// Risposta 204 No Content, indica successo senza contenuto
	c.Status(http.StatusNoContent)
}

// UpdateHost aggiorna un host esistente
// @Summary Aggiorna un host per ID
// @Description Aggiorna i dettagli di un host specifico tramite ID
// @Tags hosts
// @Accept json
// @Produce json
// @Param id path int true "ID dell'host"
// @Param host body dto.HostRequestUpdateDTO true "Host da aggiornare"
// @Success 200 {object} dto.HostResponseDTO
// @Failure 400 {object} gin.H{"error": "Invalid ID or request body"}
// @Failure 404 {object} gin.H{"error": "Host not found"}
// @Failure 500 {object} gin.H{"error": "Internal server error"}
// @Router /hosts/{id} [put]
func (h *HostController) UpdateHost(c *gin.Context) {
	idParam := c.Param("id")
	id, err := strconv.Atoi(idParam)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	// Bind dei dati JSON a HostRequestDTO
	var hostRequest dto.HostRequestUpdateDTO
	if err := c.ShouldBindJSON(&hostRequest); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	// Aggiorna l'host tramite il servizio
	if err := h.HostService.UpdateHost(uint(id), &hostRequest); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Host not found"})
		return
	}
	// Recupera l'host aggiornato per la risposta
	updatedHost, _ := h.HostService.GetHostByID(uint(id))
	c.JSON(http.StatusOK, updatedHost)
}
