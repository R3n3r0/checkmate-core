package controller

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/middleware"
)

// internalError registra l'errore nel log e risponde con un messaggio generico.
// Gli errori del database contengono nomi di tabelle, colonne e vincoli: utili
// all'operatore nel log, inutili (e informativi per un attaccante) nella risposta.
func internalError(c *gin.Context, err error, message string) {
	logger.LogErrorWithLine(err, message)
	c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
}

// attoreDi è chi fa la richiesta, come nell'audit log: l'utente SSO,
// "token <ruolo>" o l'accesso locale.
func attoreDi(c *gin.Context, guard middleware.Config) string {
	p, ok := middleware.PrincipalOf(c)
	if !ok {
		p = middleware.Identify(guard, c.Request)
	}
	if s := p.Actor(); s != "" {
		return s
	}
	if p.Auth == middleware.AuthToken {
		return prefissoAttoreToken + p.Role
	}
	return attoreLocale
}

// Le forme di attoreDi che non sono un utente SSO: identitaDelCreatore le
// rilegge.
const (
	prefissoAttoreToken = "token "
	attoreLocale        = "locale (senza autenticazione)"
)
