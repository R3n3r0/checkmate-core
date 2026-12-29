package controller

import (
	"context"
	"net/http"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	pluginsvc "go-va-continous-scanner/services/plugins"
	"go-va-continous-scanner/services/policy/nodo"

	"github.com/gin-gonic/gin"
)

// PluginController espone il registry dei plugin via HTTP: elenco (con manifest,
// per la GUI dichiarativa), esecuzione singola, e installazione/disinstallazione
// persistente dei plugin.
type PluginController struct {
	Registry PluginCatalog
	Plugins  *pluginsvc.Service
}

// PluginCatalog è ciò che il controller usa dei plugin: l'elenco e
// l'esecuzione. Lo soddisfano pluginhost.Registry e il decoratore che
// aggiunge i nodi built-in (services/agent), che così compaiono in
// GET /api/plugins come gli altri.
type PluginCatalog interface {
	List() []pluginhost.Entry
	Get(id string) (pluginhost.Entry, bool)
	Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error)
}

func NewPluginController(registry PluginCatalog, plugins *pluginsvc.Service) *PluginController {
	return &PluginController{Registry: registry, Plugins: plugins}
}

// defaultExecTimeout limita l'esecuzione di un plugin se il client non ne indica una.
const defaultExecTimeout = 30 * time.Second

// maxExecTimeout è il tetto al timeout chiesto dal client: senza, timeout_ms
// enorme tiene occupato il plugin (e la sua scansione) indefinitamente.
const maxExecTimeout = 10 * time.Minute

// ListPlugins elenca i plugin caricati con il loro manifest.
// @Summary Elenca i plugin caricati
// @Tags plugins
// @Produce json
// @Success 200 {array} pluginhost.Entry
// @Router /plugins [get]
func (p *PluginController) ListPlugins(c *gin.Context) {
	c.JSON(http.StatusOK, p.Registry.List())
}

// ExecutePlugin esegue un singolo plugin per ID.
// @Summary Esegui un plugin
// @Tags plugins
// @Accept json
// @Produce json
// @Param request body dto.PluginExecuteRequest true "Plugin da eseguire"
// @Success 200 {object} plugincontract.Output
// @Failure 400 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /plugins/execute [post]
func (p *PluginController) ExecutePlugin(c *gin.Context) {
	var req dto.PluginExecuteRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	timeout := defaultExecTimeout
	if req.TimeoutMs > 0 {
		timeout = min(time.Duration(req.TimeoutMs)*time.Millisecond, maxExecTimeout)
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), timeout)
	defer cancel()

	// Le chiavi della config prendono i nomi dello schema, come nei nodi e
	// nelle chiamate dell'agente (nodo.ChiaviCanoniche).
	config := req.Config
	if e, ok := p.Registry.Get(req.ID); ok {
		var err error
		if config, err = nodo.ChiaviCanoniche(req.Config, e.Manifest.ConfigSchema); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	out, err := p.Registry.Execute(ctx, req.ID, plugincontract.Input{
		Config: config,
		Data:   req.Data,
	})
	if err != nil {
		internalError(c, err, "esecuzione plugin fallita")
		return
	}
	c.JSON(http.StatusOK, out)
}
