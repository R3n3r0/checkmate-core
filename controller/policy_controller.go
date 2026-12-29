package controller

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"go-va-continous-scanner/helper"
	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/services/flow"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/policystore"

	"github.com/gin-gonic/gin"
)

// PolicyController gestisce le regole di policy scritte dalla console
// (docs/DESIGN-POLICY.md §5, passo 5), gli ambiti autorizzati e le modalità
// del controllo dei bersagli per team (passo 6) e la previsione della
// policy su un workflow. Le regole stanno sotto /api/admin/: solo un amministratore
// (middleware.OpsAdmin) e ogni richiesta, anche GET, va nell'audit log con
// l'attore. La previsione sta sotto /api/workflows/:id, con il perimetro dei
// team della lettura del workflow (PerimetroTeam).
type PolicyController struct {
	regole *policystore.Store
	flow   *flow.Service
	guard  middleware.Config
}

func NewPolicyController(regole *policystore.Store, flow *flow.Service, guard middleware.Config) *PolicyController {
	return &PolicyController{regole: regole, flow: flow, guard: guard}
}

// idRegola legge l'ID di una regola del DB dal percorso: il numero della
// riga o l'ID della decisione ("db:3"). Un ID "env:..." è una regola delle
// variabili, in sola lettura.
func (p *PolicyController) idRegola(c *gin.Context) (uint, bool) {
	v := c.Param("id")
	if strings.HasPrefix(v, policy.OrigineEnv+":") {
		c.JSON(http.StatusConflict, gin.H{"error": policystore.ErrSolaLettura.Error()})
		return 0, false
	}
	v = strings.TrimPrefix(v, policystore.Prefisso)
	if v == "" || strings.Trim(v, "0123456789") != "" {
		c.JSON(http.StatusNotFound, gin.H{"error": "regola non trovata"})
		return 0, false
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil || n == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "regola non trovata"})
		return 0, false
	}
	return uint(n), true
}

// ListRules elenca le regole: prima quelle delle variabili d'ambiente, in
// sola lettura, poi quelle del DB.
func (p *PolicyController) ListRules(c *gin.Context) {
	out, err := p.regole.Lista(helper.GetEnv)
	if err != nil {
		internalError(c, err, "lista delle regole di policy")
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"items": out})
}

// leggiRichiesta legge il body; false se ha già risposto.
func leggiRichiesta(c *gin.Context) (policystore.Richiesta, bool) {
	var req policystore.Richiesta
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "body non valido"})
		return req, false
	}
	return req, true
}

// erroreScrittura risponde a un errore di Crea o Aggiorna.
func erroreScrittura(c *gin.Context, err error, cosa string) {
	if errors.Is(err, policystore.ErrNonValido) {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	internalError(c, err, cosa)
}

// CreateRule crea una regola.
func (p *PolicyController) CreateRule(c *gin.Context) {
	req, ok := leggiRichiesta(c)
	if !ok {
		return
	}
	v, err := p.regole.Crea(req, attoreDi(c, p.guard))
	if err != nil {
		erroreScrittura(c, err, "creazione della regola di policy")
		return
	}
	c.JSON(http.StatusCreated, v)
}

// UpdateRule sostituisce una regola del DB.
func (p *PolicyController) UpdateRule(c *gin.Context) {
	id, ok := p.idRegola(c)
	if !ok {
		return
	}
	req, ok := leggiRichiesta(c)
	if !ok {
		return
	}
	v, found, err := p.regole.Aggiorna(id, req, attoreDi(c, p.guard))
	if err != nil {
		erroreScrittura(c, err, "modifica della regola di policy")
		return
	}
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": "regola non trovata"})
		return
	}
	c.JSON(http.StatusOK, v)
}

// DeleteRule cancella una regola del DB.
func (p *PolicyController) DeleteRule(c *gin.Context) {
	id, ok := p.idRegola(c)
	if !ok {
		return
	}
	found, err := p.regole.Elimina(id, attoreDi(c, p.guard))
	if err != nil {
		internalError(c, err, "cancellazione della regola di policy")
		return
	}
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": "regola non trovata"})
		return
	}
	c.Status(http.StatusNoContent)
}
