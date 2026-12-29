package controller

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/services/apikeys"
	"go-va-continous-scanner/services/auth"
)

// AccessController gestisce i token API creati dalla console e le sessioni
// SSO aperte: sta sotto /api/admin/, quindi lo usa solo un amministratore
// (middleware.OpsAdmin) e ogni richiesta, anche GET, va nell'audit log.
type AccessController struct {
	keys  *apikeys.Store
	sso   *auth.Service
	guard middleware.Config
}

func NewAccessController(keys *apikeys.Store, sso *auth.Service, guard middleware.Config) *AccessController {
	return &AccessController{keys: keys, sso: sso, guard: guard}
}

func idParam(c *gin.Context) (uint, bool) {
	v := c.Param("id")
	if v == "" || strings.Trim(v, "0123456789") != "" {
		c.JSON(http.StatusNotFound, gin.H{"error": "non trovato"})
		return 0, false
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil || n == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "non trovato"})
		return 0, false
	}
	return uint(n), true
}

// ListKeys elenca i token API, senza il token.
func (a *AccessController) ListKeys(c *gin.Context) {
	out, err := a.keys.Lista()
	if err != nil {
		internalError(c, err, "lista dei token API")
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"items": out})
}

// CreateKey crea un token API. Il token è nella risposta, una volta sola.
func (a *AccessController) CreateKey(c *gin.Context) {
	var req apikeys.Richiesta
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "body non valido"})
		return
	}
	token, v, err := a.keys.Crea(req, attoreDi(c, a.guard))
	if err != nil {
		if errors.Is(err, apikeys.ErrNonValido) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		internalError(c, err, "creazione del token API")
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusCreated, gin.H{"token": token, "key": v})
}

// DeleteKey revoca un token API.
func (a *AccessController) DeleteKey(c *gin.Context) {
	id, ok := idParam(c)
	if !ok {
		return
	}
	found, err := a.keys.Revoca(id)
	if err != nil {
		internalError(c, err, "revoca del token API")
		return
	}
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": "token non trovato"})
		return
	}
	c.Status(http.StatusNoContent)
}

// SessionView è una sessione SSO aperta come la vede l'amministratore.
type SessionView struct {
	ID            uint       `json:"id"`
	Subject       string     `json:"subject"`
	Email         string     `json:"email"`
	Name          string     `json:"name"`
	Role          string     `json:"role"`
	Teams         []string   `json:"teams"`
	CreatedAt     time.Time  `json:"created_at"`
	LastSeen      time.Time  `json:"last_seen"`
	ExpiresAt     time.Time  `json:"expires_at"`
	RevalidatedAt *time.Time `json:"revalidated_at,omitempty"`
}

// ListSessions elenca le sessioni SSO aperte.
func (a *AccessController) ListSessions(c *gin.Context) {
	if a.sso == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSO non configurato"})
		return
	}
	rows, err := a.sso.Sessions.Aperte()
	if err != nil {
		internalError(c, err, "lista delle sessioni")
		return
	}
	out := make([]SessionView, 0, len(rows))
	for _, s := range rows {
		teams := []string{}
		if s.Teams != "" {
			teams = strings.Split(s.Teams, ",")
		}
		out = append(out, SessionView{
			ID: s.ID, Subject: s.Subject, Email: s.Email, Name: s.Name, Role: s.Role, Teams: teams,
			CreatedAt: s.CreatedAt, LastSeen: s.LastSeen, ExpiresAt: s.ExpiresAt, RevalidatedAt: s.RevalidatedAt,
		})
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"items": out})
}

// DeleteSession chiude una sessione SSO: la persona deve rientrare, e al
// login ruolo e team si rileggono dai gruppi. Con ?all=1 chiude tutte le
// sessioni della stessa persona.
func (a *AccessController) DeleteSession(c *gin.Context) {
	if a.sso == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSO non configurato"})
		return
	}
	id, ok := idParam(c)
	if !ok {
		return
	}
	if c.Query("all") == "1" {
		var subject string
		rows, err := a.sso.Sessions.Aperte()
		if err != nil {
			internalError(c, err, "lista delle sessioni")
			return
		}
		for _, s := range rows {
			if s.ID == id {
				subject = s.Subject
			}
		}
		if subject == "" {
			c.JSON(http.StatusNotFound, gin.H{"error": "sessione non trovata"})
			return
		}
		n, err := a.sso.Sessions.ChiudiUtente(subject)
		if err != nil {
			internalError(c, err, "chiusura delle sessioni")
			return
		}
		c.JSON(http.StatusOK, gin.H{"closed": n})
		return
	}
	found, err := a.sso.Sessions.Chiudi(id)
	if err != nil {
		internalError(c, err, "chiusura della sessione")
		return
	}
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": "sessione non trovata"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"closed": 1})
}
