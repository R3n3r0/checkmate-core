package controller

import (
	"errors"
	"net/http"

	"go-va-continous-scanner/middleware"
	pluginsvc "go-va-continous-scanner/services/plugins"

	"github.com/gin-gonic/gin"
)

// PluginCapabilitiesRequest è il body di PUT /api/plugins/:id/capabilities:
// le capability da concedere, vuoto per revocarle.
type PluginCapabilitiesRequest struct {
	Granted []string `json:"granted"`
}

func capabilityError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, pluginsvc.ErrPluginNonTrovato):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, pluginsvc.ErrCapability):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		internalError(c, err, "concessione delle capability fallita")
	}
}

// GetPluginCapabilities dice quali capability Linux un plugin installato
// chiede nel manifest, quali gli sono concesse e quali l'host concede.
// @Summary Capability di un plugin installato
// @Tags plugins
// @Produce json
// @Param id path string true "EntryID del plugin (nome@runtime)"
// @Success 200 {object} pluginsvc.StatoCapabilities
// @Router /plugins/{id}/capabilities [get]
func (p *PluginController) GetPluginCapabilities(c *gin.Context) {
	st, err := p.Plugins.Capabilities(c.Param("id"))
	if err != nil {
		capabilityError(c, err)
		return
	}
	c.JSON(http.StatusOK, st)
}

// PutPluginCapabilities concede (o revoca, con un elenco vuoto) le
// capability Linux a un plugin installato e lo ricarica. Solo
// l'amministratore (middleware.PluginAdmin); ogni concessione resta nel log
// e nell'audit.
// @Summary Concedi capability a un plugin
// @Tags plugins
// @Accept json
// @Produce json
// @Param id path string true "EntryID del plugin (nome@runtime)"
// @Param body body PluginCapabilitiesRequest true "capability concesse"
// @Success 200 {object} pluginsvc.StatoCapabilities
// @Router /plugins/{id}/capabilities [put]
func (p *PluginController) PutPluginCapabilities(c *gin.Context) {
	var in PluginCapabilitiesRequest
	vuoto, err := leggiBody(c, &in)
	if err == nil && vuoto {
		err = errors.New("body mancante")
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	pr, _ := middleware.PrincipalOf(c)
	da := pr.Actor()
	if da == "" {
		da = "token " + pr.Role
	}
	st, err := p.Plugins.ConcediCapabilities(c.Param("id"), in.Granted, da)
	if err != nil {
		capabilityError(c, err)
		return
	}
	c.JSON(http.StatusOK, st)
}
