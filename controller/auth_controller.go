package controller

import (
	"net/http"

	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/auth"

	"github.com/gin-gonic/gin"
)

// AuthController espone il login SSO (/auth/*) e GET /api/me. Con l'SSO
// spento (svc nil) /auth/config risponde {"oidc": false} e le altre route
// /auth/* 404.
type AuthController struct {
	svc   *auth.Service
	guard middleware.Config
}

func NewAuthController(svc *auth.Service, guard middleware.Config) *AuthController {
	return &AuthController{svc: svc, guard: guard}
}

// AuthConfigResponse dice alla console quali modi di accesso offre il server.
type AuthConfigResponse struct {
	OIDC bool `json:"oidc"`
}

// MeResponse descrive chi sta usando l'API.
type MeResponse struct {
	User  string `json:"user"`
	Email string `json:"email"`
	// Role è il ruolo effettivo: admin, operator o viewer.
	Role string `json:"role"`
	// Auth è "oidc" (sessione SSO), "token" (API_TOKEN o ADMIN_TOKEN),
	// "apikey" (token creato dalla console) o "none" (nessuna
	// autenticazione richiesta).
	Auth string `json:"auth"`
	// PerTeam: la persona vede solo i workflow e gli asset dei suoi Teams e
	// quelli comuni (OIDC_TEAM_GROUP_PREFIX).
	PerTeam bool     `json:"per_team,omitempty"`
	Teams   []string `json:"teams,omitempty"`
}

// Config dice se l'SSO è configurato. È pubblica: la console la legge prima
// di sapere se l'utente è autenticato.
func (a *AuthController) Config(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, AuthConfigResponse{OIDC: a.svc != nil})
}

// Me ritorna l'utente della richiesta, come l'ha riconosciuto Guard.
//
// @Summary Utente corrente
// @Tags auth
// @Produce json
// @Success 200 {object} MeResponse
// @Router /me [get]
func (a *AuthController) Me(c *gin.Context) {
	p, ok := middleware.PrincipalOf(c)
	if !ok {
		p = middleware.Identify(a.guard, c.Request)
	}
	resp := MeResponse{Role: middleware.EffectiveRole(a.guard, p), Auth: p.Auth}
	if acc := p.Accesso(); !acc.Tutto {
		resp.PerTeam, resp.Teams = true, acc.Team
	}
	switch p.Auth {
	case middleware.AuthOIDC:
		resp.User, resp.Email = p.Name, p.Email
		if resp.User == "" {
			resp.User = p.Subject
		}
	case middleware.AuthAPIKey:
		resp.User = "api-key " + p.Name
	case middleware.AuthToken:
		resp.User = "api-token"
		if p.Role == model.RoleAdmin {
			resp.User = "admin-token"
		}
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, resp)
}
