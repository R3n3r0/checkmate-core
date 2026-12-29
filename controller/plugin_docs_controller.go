package controller

import (
	"net/http"

	plugindocs "go-va-continous-scanner/docs/plugins"
	"go-va-continous-scanner/plugincontract"

	"github.com/gin-gonic/gin"
)

// PluginDocs è la documentazione di un plugin per il dettaglio nella console.
type PluginDocs struct {
	Markdown string `json:"markdown"`
	// Source dice da dove viene: "docs" (scheda incorporata in
	// docs/plugins), "manifest" (Details del manifest) o "none".
	Source string `json:"source"`
}

// DocsFor sceglie la documentazione di un plugin: vince la scheda
// incorporata, poi la descrizione estesa del manifest (già limitata
// dall'host), altrimenti nulla.
func DocsFor(m plugincontract.Manifest) PluginDocs {
	if md, ok := plugindocs.Lookup(m.Name); ok {
		return PluginDocs{Markdown: md, Source: "docs"}
	}
	if m.Details != "" {
		return PluginDocs{Markdown: m.Details, Source: "manifest"}
	}
	return PluginDocs{Source: "none"}
}

// GetPluginDocs ritorna la documentazione Markdown di un plugin.
// @Summary Documentazione di un plugin
// @Tags plugins
// @Produce json
// @Param id path string true "EntryID del plugin (nome@runtime)"
// @Success 200 {object} PluginDocs
// @Failure 404 {object} map[string]string
// @Router /plugins/{id}/docs [get]
func (p *PluginController) GetPluginDocs(c *gin.Context) {
	e, ok := p.Registry.Get(c.Param("id"))
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "plugin non trovato"})
		return
	}
	c.JSON(http.StatusOK, DocsFor(e.Manifest))
}
