package controller

import (
	"errors"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/policystore"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ListModes elenca le modalità del controllo dei bersagli per team (passo
// 6): "*" è quella dei team senza una propria, e senza righe il controllo
// è spento ovunque. applica_disponibile dice alla console se offrire
// "applica" (policystore.ApplicaDisponibile).
func (p *PolicyController) ListModes(c *gin.Context) {
	out, err := p.regole.ListaModalita()
	if err != nil {
		internalError(c, err, "lista delle modalità dei bersagli")
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"items": out, "applica_disponibile": p.regole.AccettaApplica()})
}

// SetMode imposta la modalità di un team (o di "*"): body {"mode":
// "off"|"registra"|"applica"}. "applica" è 400 solo se lo store non lo
// accetta (policystore.ApplicaDisponibile, ErrApplicaNonDisponibile).
func (p *PolicyController) SetMode(c *gin.Context) {
	var req struct {
		Mode string `json:"mode"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "body non valido"})
		return
	}
	v, err := p.regole.ImpostaModalita(c.Param("team"), req.Mode, attoreDi(c, p.guard))
	if err != nil {
		if errors.Is(err, policystore.ErrModalitaNonValida) || errors.Is(err, policystore.ErrApplicaNonDisponibile) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		internalError(c, err, "modifica della modalità dei bersagli")
		return
	}
	c.JSON(http.StatusOK, v)
}

// DeleteMode toglie la modalità di un team, che torna a quella di "*".
func (p *PolicyController) DeleteMode(c *gin.Context) {
	found, err := p.regole.EliminaModalita(c.Param("team"), attoreDi(c, p.guard))
	if err != nil {
		if errors.Is(err, policystore.ErrModalitaNonValida) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		internalError(c, err, "cancellazione della modalità dei bersagli")
		return
	}
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": "modalità non trovata"})
		return
	}
	c.Status(http.StatusNoContent)
}

// WorkflowPolicy dice cosa deciderebbe la policy su ogni nodo del workflow
// se partisse ora, con il soggetto della richiesta e l'origine di
// ?origine= (default manuale). È una previsione: senza ingressi, con la
// config salvata; il controllo dei bersagli guarda solo quelli della
// config, e il motivo lo dice.
func (p *PolicyController) WorkflowPolicy(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return
	}
	origine := c.DefaultQuery("origine", policy.OrigineManuale)
	if !slices.Contains(policystore.OriginiNote, origine) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "origine deve essere una fra " + strings.Join(policystore.OriginiNote, ", ")})
		return
	}
	lancio := lancioDi(c)
	lancio.Origine = origine
	if q := c.Query("ingaggio_id"); q != "" {
		n, perr := strconv.ParseUint(q, 10, 64)
		if perr != nil || n == 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "ingaggio_id deve essere un intero positivo"})
			return
		}
		lancio.IngaggioID = uint(n)
	}
	out, err := p.flow.SpiegaPolicy(uint(id), lancio)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Workflow not found"})
			return
		}
		internalError(c, err, "previsione della policy")
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, out)
}
