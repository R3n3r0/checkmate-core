package controller

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/services/assets"
	"go-va-continous-scanner/services/findings"
)

// AssetController espone i metadati degli host dei finding: proprietario,
// tag, criticità e note. Leggere è per tutti i ruoli, scrivere per operator
// e admin: lo decide Guard (viewer è in sola lettura), e Audit registra ogni
// modifica.
type AssetController struct {
	store *assets.Store
	guard middleware.Config
}

func NewAssetController(store *assets.Store, guard middleware.Config) *AssetController {
	return &AssetController{store: store, guard: guard}
}

// assetError risponde all'errore di un'operazione sugli asset.
func assetError(c *gin.Context, err error, message string) {
	switch {
	case errors.Is(err, assets.ErrInvalid), errors.Is(err, findings.ErrInvalidFilter):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, assets.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, assets.ErrDuplicate):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		internalError(c, err, message)
	}
}

func assetID(c *gin.Context) (uint, bool) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil || id == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return 0, false
	}
	return uint(id), true
}

// attore è chi fa la richiesta, per updated_by: come nell'audit log.
func (a *AssetController) attore(c *gin.Context) string { return attoreDi(c, a.guard) }

// assetBody legge il body di POST e PUT, rifiutando i campi sconosciuti.
func assetBody(c *gin.Context) (dto.AssetRequest, bool) {
	var in dto.AssetRequest
	vuoto, err := leggiBody(c, &in)
	if err == nil && vuoto {
		err = errors.New("body mancante")
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return in, false
	}
	return in, true
}

// ListAssets elenca i metadati degli host, dal più critico.
// @Summary Elenca gli asset (metadati degli host)
// @Tags assets
// @Produce json
// @Param tag query string false "tag esatto"
// @Param owner query string false "proprietario esatto; - per gli host senza"
// @Param criticality query string false "criticità minima: low, medium, high, critical; - per gli host senza"
// @Param search query string false "testo cercato in host, proprietario e note"
// @Param page query int false "pagina, da 1"
// @Param size query int false "elementi per pagina (default 50, massimo 500)"
// @Success 200 {object} dto.AssetPage
// @Router /assets [get]
func (a *AssetController) ListAssets(c *gin.Context) {
	f, err := assets.ParseFilter(c.Query)
	if err != nil {
		assetError(c, err, "")
		return
	}
	f.Accesso = accessoFiltro(c)
	page, err := a.store.List(f)
	if err != nil {
		internalError(c, err, "lettura degli asset fallita")
		return
	}
	c.JSON(http.StatusOK, page)
}

// GetAsset restituisce i metadati di un host.
// @Summary Dettaglio di un asset
// @Tags assets
// @Produce json
// @Param id path int true "ID asset"
// @Success 200 {object} dto.AssetDTO
// @Router /assets/{id} [get]
func (a *AssetController) GetAsset(c *gin.Context) {
	id, ok := assetID(c)
	if !ok {
		return
	}
	out, err := a.store.GetPer(id, accessoFiltro(c))
	if err != nil {
		assetError(c, err, "lettura dell'asset fallita")
		return
	}
	c.JSON(http.StatusOK, out)
}

// CreateAsset salva i metadati di un host che non ne ha.
// @Summary Crea un asset
// @Tags assets
// @Accept json
// @Produce json
// @Param body body dto.AssetRequest true "host, owner, tags, criticality, notes"
// @Success 201 {object} dto.AssetDTO
// @Failure 400 {object} map[string]string
// @Failure 409 {object} map[string]string
// @Router /assets [post]
func (a *AssetController) CreateAsset(c *gin.Context) {
	in, ok := assetBody(c)
	if !ok {
		return
	}
	if in.Team, ok = teamScelto(c, in.Team, true); !ok {
		return
	}
	out, err := a.store.Create(in, a.attore(c))
	if err == nil {
		out, err = a.store.GetPer(out.ID, accessoFiltro(c))
	}
	if err != nil {
		assetError(c, err, "creazione dell'asset fallita")
		return
	}
	c.JSON(http.StatusCreated, out)
}

// UpdateAsset sostituisce i metadati di un host.
// @Summary Modifica un asset
// @Tags assets
// @Accept json
// @Produce json
// @Param id path int true "ID asset"
// @Param body body dto.AssetRequest true "host, owner, tags, criticality, notes"
// @Success 200 {object} dto.AssetDTO
// @Failure 400 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Failure 409 {object} map[string]string
// @Router /assets/{id} [put]
func (a *AssetController) UpdateAsset(c *gin.Context) {
	id, ok := assetID(c)
	if !ok {
		return
	}
	in, ok := assetBody(c)
	if !ok {
		return
	}
	// Il team di oggi lo ha controllato PerimetroTeam.
	if in.Team, ok = teamScelto(c, in.Team, false); !ok {
		return
	}
	out, err := a.store.Update(id, in, a.attore(c))
	if err == nil {
		out, err = a.store.GetPer(id, accessoFiltro(c))
	}
	if err != nil {
		assetError(c, err, "modifica dell'asset fallita")
		return
	}
	c.JSON(http.StatusOK, out)
}

// DeleteAsset cancella i metadati di un host; i suoi finding restano.
// @Summary Cancella un asset
// @Tags assets
// @Param id path int true "ID asset"
// @Success 204
// @Router /assets/{id} [delete]
func (a *AssetController) DeleteAsset(c *gin.Context) {
	id, ok := assetID(c)
	if !ok {
		return
	}
	if err := a.store.Delete(id); err != nil {
		assetError(c, err, "cancellazione dell'asset fallita")
		return
	}
	c.Status(http.StatusNoContent)
}
