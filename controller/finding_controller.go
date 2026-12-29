package controller

import (
	"errors"
	"net/http"
	"strconv"

	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/findings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// FindingController espone i finding persistiti, la loro storia e il
// riepilogo per la console, e il triage: stato, assegnatario e commenti. Il
// triage si legge con ogni ruolo e si scrive con operator e admin: lo decide
// Guard (viewer è in sola lettura), e Audit registra ogni modifica.
type FindingController struct {
	store    *findings.Store
	registry *pluginhost.Registry
	guard    middleware.Config
}

func NewFindingController(store *findings.Store, registry *pluginhost.Registry, guard middleware.Config) *FindingController {
	return &FindingController{store: store, registry: registry, guard: guard}
}

// attore è chi fa la richiesta, per la storia del triage e i commenti: come
// nell'audit log.
func (f *FindingController) attore(c *gin.Context) string {
	p, ok := middleware.PrincipalOf(c)
	if !ok {
		p = middleware.Identify(f.guard, c.Request)
	}
	if s := p.Actor(); s != "" {
		return s
	}
	if p.Auth == middleware.AuthToken {
		return "token " + p.Role
	}
	return "locale (senza autenticazione)"
}

// findingID legge l'ID del finding dal percorso; se non è valido risponde 400.
func findingID(c *gin.Context) (uint, bool) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil || id == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return 0, false
	}
	return uint(id), true
}

// triageError risponde all'errore di un'operazione di triage.
func triageError(c *gin.Context, err error, message string) {
	switch {
	case errors.Is(err, findings.ErrTriageInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, findings.ErrTriageConflict):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, gorm.ErrRecordNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Finding not found"})
	default:
		internalError(c, err, message)
	}
}

// bodyOrBadRequest legge un body JSON obbligatorio, rifiutando i campi
// sconosciuti.
func bodyOrBadRequest(c *gin.Context, dst any) bool {
	vuoto, err := leggiBody(c, dst)
	if err == nil && vuoto {
		err = errors.New("body mancante")
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return false
	}
	return true
}

// filterOrBadRequest legge i filtri, run_id compreso; se non sono validi
// risponde 400.
func filterOrBadRequest(c *gin.Context, store *findings.Store) (findings.Filter, bool) {
	f, err := findings.ParseFilter(c.Query)
	if err == nil {
		// Chi lavora per team vede i soli finding dei workflow dei suoi
		// team e di quelli comuni, e un run_id di un altro team è come
		// uno che non c'è.
		f.Accesso = accessoFiltro(c)
		if err = store.RisolviRun(&f); err != nil && !errors.Is(err, findings.ErrInvalidFilter) {
			internalError(c, err, "lettura del run fallita")
			return f, false
		}
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return f, false
	}
	return f, true
}

// accessoFiltro è il perimetro della richiesta per i metodi dello store:
// nil se vede tutto.
func accessoFiltro(c *gin.Context) *accesso.Accesso {
	if acc := middleware.AccessoOf(c); !acc.Tutto {
		return &acc
	}
	return nil
}

// GetFinding restituisce un finding con la sua storia.
// @Summary Dettaglio di un finding
// @Tags findings
// @Produce json
// @Param id path int true "ID finding"
// @Success 200 {object} dto.FindingDetailDTO
// @Router /findings/{id} [get]
func (f *FindingController) GetFinding(c *gin.Context) {
	id, ok := findingID(c)
	if !ok {
		return
	}
	resp, err := f.store.GetPer(id, accessoFiltro(c))
	if err != nil {
		triageError(c, err, "lettura finding fallita")
		return
	}
	c.JSON(http.StatusOK, resp)
}
