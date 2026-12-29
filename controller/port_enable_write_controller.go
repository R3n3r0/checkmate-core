package controller

import (
	"go-va-continous-scanner/dto"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
)

// CreatePortEnable Endpoint per aggiungere un nuovo PortEnable
// @Summary Aggiungi un nuovo PortEnable
// @Description Crea un nuovo PortEnable nel sistema
// @Tags PortEnables
// @Accept json
// @Produce json
// @Param PortEnable body dto.PortEnableRequestDTO true "PortEnable da aggiungere"
// @Success 201 {object} dto.PortEnableResponseDTO
// @Failure 400 {object} gin.H{"error": "bad request"}
// @Failure 500 {object} gin.H{"error": "internal server error"}
// @Router /port-enables/ [post]
func (h *PortEnableController) CreatePortEnable(c *gin.Context) {
	var newPortEnable dto.PortEnableRequestDTO
	if err := c.ShouldBindJSON(&newPortEnable); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	PortEnableResponse, err := h.portEnableService.AddPortEnable(&newPortEnable)
	if err != nil {
		internalError(c, err, "operazione sul database fallita")
		return
	}
	c.JSON(http.StatusCreated, PortEnableResponse)
}

// DeletePortEnable elimina un PortEnable tramite ID
// @Summary Elimina un PortEnable per ID
// @Description Elimina un PortEnable specifico tramite il suo ID
// @Tags PortEnables
// @Accept json
// @Produce json
// @Param id path int true "ID dell'PortEnable"
// @Success 204 "No Content"
// @Failure 400 {object} gin.H{"error": "Invalid ID"}
// @Failure 404 {object} gin.H{"error": "PortEnable not found"}
// @Failure 500 {object} gin.H{"error": "Internal server error"}
// @Router /port-enables/{id} [delete]
func (h *PortEnableController) DeletePortEnable(c *gin.Context) {
	idParam := c.Param("id")
	id, err := strconv.Atoi(idParam)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	// Chiama il servizio per eliminare l'PortEnable
	if err := h.portEnableService.DeletePortEnable(uint(id)); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "PortEnable not found"})
		return
	}
	// Risposta 204 No Content, indica successo senza contenuto
	c.Status(http.StatusNoContent)
}

// UpdatePortEnable aggiorna un PortEnable esistente
// @Summary Aggiorna un PortEnable per ID
// @Description Aggiorna i dettagli di un PortEnable specifico tramite ID
// @Tags PortEnables
// @Accept json
// @Produce json
// @Param id path int true "ID dell'PortEnable"
// @Param PortEnable body dto.PortEnableRequestUpdateDTO true "PortEnable da aggiornare"
// @Success 200 {object} dto.PortEnableResponseDTO
// @Failure 400 {object} gin.H{"error": "Invalid ID or request body"}
// @Failure 404 {object} gin.H{"error": "PortEnable not found"}
// @Failure 500 {object} gin.H{"error": "Internal server error"}
// @Router /port-enables/{id} [put]
func (h *PortEnableController) UpdatePortEnable(c *gin.Context) {
	idParam := c.Param("id")
	id, err := strconv.Atoi(idParam)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	// Bind dei dati JSON a PortEnableRequestDTO
	var PortEnableRequest dto.PortEnableRequestUpdateDTO
	if err := c.ShouldBindJSON(&PortEnableRequest); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	// Aggiorna l'PortEnable tramite il servizio
	if err := h.portEnableService.UpdatePortEnable(uint(id), &PortEnableRequest); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "PortEnable not found"})
		return
	}
	// Recupera l'PortEnable aggiornato per la risposta
	updatedPortEnable, _ := h.portEnableService.GetPortEnableByID(uint(id))
	c.JSON(http.StatusOK, updatedPortEnable)
}
