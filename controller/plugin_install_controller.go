package controller

import (
	"net/http"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/pluginhost"
	pluginsvc "go-va-continous-scanner/services/plugins"

	"github.com/gin-gonic/gin"
)

// InstallPlugin installa un plugin caricato via multipart (campo "file"), con
// runtime e trust. Regola di sicurezza: un .so richiede trust=trusted; i plugin
// non fidati devono usare il runtime subprocess (isolato).
// @Summary Installa un plugin
// @Tags plugins
// @Accept multipart/form-data
// @Produce json
// @Param file formData file true "Binario del plugin (.so o eseguibile)"
// @Param runtime formData string true "so | subprocess"
// @Param trust formData string true "trusted | untrusted"
// @Success 201 {object} model.InstalledPlugin
// @Router /plugins/install [post]
func (p *PluginController) InstallPlugin(c *gin.Context) {
	fileHeader, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "campo file mancante"})
		return
	}
	rt := pluginhost.Runtime(c.PostForm("runtime"))
	trust := model.PluginTrust(c.PostForm("trust"))
	signature := c.PostForm("signature") // firma ed25519 del binario in base64 (opzionale)

	f, err := fileHeader.Open()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	defer f.Close()

	rec, err := p.Plugins.Install(fileHeader.Filename, f, rt, trust, signature, c.PostForm("rootfs"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, rec)
}

// InstallPluginFromRepo clona un repository, compila il plugin e lo installa.
// @Summary Installa un plugin da repository remoto
// @Tags plugins
// @Accept json
// @Produce json
// @Param request body dto.PluginRepoInstallRequest true "Repository e riferimento"
// @Success 201 {object} model.InstalledPlugin
// @Router /plugins/install-repo [post]
func (p *PluginController) InstallPluginFromRepo(c *gin.Context) {
	var req dto.PluginRepoInstallRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	rec, err := p.Plugins.InstallFromRepo(c.Request.Context(), pluginsvc.RepoInstallOptions{
		RepoURL: req.RepoURL,
		Tag:     req.Tag,
		Branch:  req.Branch,
		SubPath: req.SubPath,
		RootFS:  req.RootFS,
	})
	if err != nil {
		logger.LogErrorWithLine(err, "installazione plugin da repository fallita")
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, rec)
}

// UninstallPlugin disinstalla un plugin per EntryID ("nome@runtime").
// @Summary Disinstalla un plugin
// @Tags plugins
// @Param id path string true "EntryID del plugin (nome@runtime)"
// @Success 204 "No Content"
// @Router /plugins/{id} [delete]
func (p *PluginController) UninstallPlugin(c *gin.Context) {
	id := c.Param("id")
	if err := p.Plugins.Uninstall(id); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.Status(http.StatusNoContent)
}
