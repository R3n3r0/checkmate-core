package middleware

import (
	"crypto/subtle"
	"net"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// denyAdmin rifiuta un'operazione riservata all'amministratore. Chi è entrato
// con SSO riceve 403: il suo ruolo non cambia riprovando. Agli altri si
// risponde 401, così la console chiede il token giusto.
func denyAdmin(c *gin.Context, cfg Config, p Principal) {
	switch {
	case p.Auth == AuthOIDC || p.Auth == AuthAPIKey:
		abort(c, http.StatusForbidden, "operazione riservata agli amministratori: il tuo ruolo è "+p.Role)
	case cfg.AdminToken != "":
		c.Header("WWW-Authenticate", `Bearer realm="checkmate-admin"`)
		abort(c, http.StatusUnauthorized, "operazione riservata: serve il token di amministrazione (ADMIN_TOKEN)")
	default:
		c.Header("WWW-Authenticate", `Bearer realm="checkmate"`)
		msg := "token mancante o non valido"
		if cfg.Sessions != nil {
			msg = "autenticazione richiesta: accedi con SSO o usa un token API"
		}
		abort(c, http.StatusUnauthorized, msg)
	}
}

func validBearer(header, token string) bool {
	got, ok := bearerOf(header)
	return ok && subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

// bearerOf estrae il token da un header Authorization: Bearer.
func bearerOf(header string) (string, bool) {
	const prefix = "Bearer "
	if len(header) < len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", false
	}
	got := strings.TrimSpace(header[len(prefix):])
	return got, got != ""
}

func hasBody(r *http.Request) bool {
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return r.ContentLength != 0
	}
	return false
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.ToLower(h)
	}
	return strings.ToLower(strings.Trim(hostport, "[]"))
}

func abort(c *gin.Context, status int, msg string) {
	c.AbortWithStatusJSON(status, gin.H{"error": msg})
}
