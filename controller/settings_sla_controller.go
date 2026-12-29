package controller

import (
	"errors"
	"fmt"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/services/settings"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// GetSLA ritorna la politica di scadenza dei finding: i giorni per gravità,
// i default e chi l'ha cambiata.
//
// @Summary Politica SLA dei finding
// @Tags settings
// @Produce json
// @Success 200 {object} settings.SLAImpostata
// @Router /settings/sla [get]
func (s *SettingsController) GetSLA(c *gin.Context) {
	p, err := s.store.SLA()
	if err != nil {
		internalError(c, err, "lettura della politica SLA")
		return
	}
	c.JSON(http.StatusOK, p)
}

// PutSLA salva la politica di scadenza: tutti e cinque i campi, in giorni
// (0 = nessuna scadenza). Solo admin.
//
// @Summary Salva la politica SLA dei finding
// @Tags settings
// @Accept json
// @Produce json
// @Param body body settings.AggiornaSLA true "giorni per critical, high, medium, low, info"
// @Success 200 {object} settings.SLAImpostata
// @Failure 400 {object} map[string]string
// @Router /settings/sla [put]
func (s *SettingsController) PutSLA(c *gin.Context) {
	var in settings.AggiornaSLA
	vuoto, err := leggiBody(c, &in)
	if err == nil && vuoto {
		err = errors.New("body mancante")
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	attore := s.attore(c)
	p, err := s.store.AggiornaSLA(in, attore)
	if errors.Is(err, settings.ErrValidazione) {
		c.JSON(http.StatusBadRequest, gin.H{"error": strings.TrimPrefix(err.Error(), settings.ErrValidazione.Error()+": ")})
		return
	}
	if err != nil {
		internalError(c, err, "salvataggio della politica SLA")
		return
	}
	logger.LogInfo(fmt.Sprintf("politica SLA aggiornata da %s: critical %d, high %d, medium %d, low %d, info %d giorni",
		attore, p.Policy.Critical, p.Policy.High, p.Policy.Medium, p.Policy.Low, p.Policy.Info))
	c.JSON(http.StatusOK, p)
}

// DeleteSLA cancella la politica salvata e ripristina i default. Solo admin.
//
// @Summary Ripristina la politica SLA predefinita
// @Tags settings
// @Produce json
// @Success 200 {object} settings.SLAImpostata
// @Router /settings/sla [delete]
func (s *SettingsController) DeleteSLA(c *gin.Context) {
	p, err := s.store.RipristinaSLA()
	if err != nil {
		internalError(c, err, "ripristino della politica SLA")
		return
	}
	logger.LogInfo(fmt.Sprintf("politica SLA ripristinata ai default da %s", s.attore(c)))
	c.JSON(http.StatusOK, p)
}
