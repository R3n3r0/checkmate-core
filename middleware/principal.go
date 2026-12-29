package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"
)

// Modi con cui una richiesta si autentica, come li riporta GET /api/me.
const (
	AuthToken = "token" // Bearer API_TOKEN o ADMIN_TOKEN
	AuthOIDC  = "oidc"  // cookie di una sessione aperta con SSO
	// AuthAPIKey è un token creato dalla console (services/apikeys), con
	// il suo ruolo e i suoi team.
	AuthAPIKey = "apikey"
	AuthNone   = "none" // nessuna credenziale valida
)

// Principal è chi sta facendo la richiesta.
type Principal struct {
	Auth string
	// Role è il ruolo dichiarato dalla credenziale: per i token quello di
	// RoleOf, per le sessioni quello assegnato al login dai gruppi. Quello che
	// la richiesta può fare davvero lo dice EffectiveRole.
	Role    string
	Subject string
	Email   string
	// EmailVerified: l'IdP ha detto verificata l'email (email_verified).
	EmailVerified bool
	Name          string
	// KeyID è l'ID del token API (model.APIKey.ID) per AuthAPIKey: il
	// nome lo può ripetere un'altra chiave.
	KeyID uint
	// KeyCreatedBy è chi ha creato il token API (model.APIKey.CreatedBy,
	// nella forma di Actor) per AuthAPIKey: non decide le richieste della
	// policy dei run lanciati con il token.
	KeyCreatedBy string
	// PerTeam: la persona lavora per team (services/accesso) e vede solo
	// le risorse di Teams e quelle comuni. Solo per sessioni SSO non admin
	// con OIDC_TEAM_GROUP_PREFIX e per i token API creati per team.
	PerTeam bool
	Teams   []string
}

// Accesso è il perimetro del Principal: per team, o tutto.
func (p Principal) Accesso() accesso.Accesso {
	if (p.Auth == AuthOIDC || p.Auth == AuthAPIKey) && p.PerTeam {
		return accesso.PerTeam(p.Teams)
	}
	return accesso.Pieno
}

// AccessoOf è il perimetro della richiesta, dal Principal che Guard le ha
// associato. Fuori da Guard (test dei controller, route senza /api) vale
// tutto: ogni route /api passa da Guard.
func AccessoOf(c *gin.Context) accesso.Accesso {
	if p, ok := PrincipalOf(c); ok {
		return p.Accesso()
	}
	return accesso.Pieno
}

// Actor è l'utente da scrivere nell'audit log: l'email, o il subject se
// l'identity provider non la fornisce. Vuoto per token e anonimi.
func (p Principal) Actor() string {
	if p.Auth == AuthAPIKey {
		return "api-key " + p.Name
	}
	if p.Auth != AuthOIDC {
		return ""
	}
	if p.Email != "" {
		return p.Email
	}
	return p.Subject
}

// SessionResolver riconosce il cookie di sessione di una richiesta. Lo
// fornisce il servizio OIDC (services/auth); nil se l'SSO non è configurato.
type SessionResolver func(r *http.Request) (Principal, bool)

// APIKeyResolver riconosce un token API creato dalla console
// (services/apikeys): ritorna il Principal con ruolo e team del token.
type APIKeyResolver func(token string) (Principal, bool)

const principalKey = "checkmate.principal"

// PrincipalOf ritorna il Principal che Guard ha associato alla richiesta.
func PrincipalOf(c *gin.Context) (Principal, bool) {
	v, ok := c.Get(principalKey)
	if !ok {
		return Principal{}, false
	}
	p, ok := v.(Principal)
	return p, ok
}

// Identify riconosce la credenziale della richiesta. Un Bearer valido vale più
// del cookie: un client che manda entrambi è un'automazione, e il token non
// può arrivare da una pagina di un altro sito. Un Bearer non valido non
// annulla una sessione valida (la console può avere un token vecchio salvato).
func Identify(cfg Config, r *http.Request) Principal {
	authz := r.Header.Get("Authorization")
	switch role := RoleOf(cfg, authz); role {
	case model.RoleAdmin, model.RoleOperator:
		return Principal{Auth: AuthToken, Role: role}
	}
	if cfg.APIKeys != nil {
		if tok, ok := bearerOf(authz); ok {
			if p, ok := cfg.APIKeys(tok); ok {
				p.Auth = AuthAPIKey
				return p
			}
		}
	}
	if cfg.Sessions != nil {
		if p, ok := cfg.Sessions(r); ok {
			p.Auth = AuthOIDC
			return p
		}
	}
	return Principal{Auth: AuthNone, Role: model.RoleAnonymous}
}

// EffectiveRole è il ruolo con cui Guard autorizza la richiesta:
//
//   - una sessione SSO ha il ruolo assegnato al login;
//   - ADMIN_TOKEN è admin; API_TOKEN è operator, ma senza ADMIN_TOKEN può
//     anche installare plugin (comportamento di sempre) e quindi vale admin;
//   - senza credenziali, se l'autenticazione non è richiesta (loopback senza
//     token né SSO) si può fare tutto, tranne le operazioni riservate quando
//     c'è un ADMIN_TOKEN; se è richiesta, anonymous non può nulla.
func EffectiveRole(cfg Config, p Principal) string {
	switch p.Auth {
	case AuthOIDC, AuthAPIKey:
		return p.Role
	case AuthToken:
		if p.Role == model.RoleOperator && cfg.AdminToken == "" {
			return model.RoleAdmin
		}
		return p.Role
	}
	switch {
	case cfg.AuthRequired():
		return model.RoleAnonymous
	case cfg.AdminToken == "":
		return model.RoleAdmin
	}
	return model.RoleOperator
}

// readOnly sono i metodi concessi al ruolo viewer.
func readOnly(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}
