package middleware

import (
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/model"
)

// RoleOf dice con quale ruolo si presenta una richiesta, dal suo header
// Authorization: admin se porta ADMIN_TOKEN, operator se porta API_TOKEN,
// anonymous altrimenti (anche quando nessun token è configurato). Il confronto
// è a tempo costante. Non dice se la richiesta è autorizzata: lo decide Guard.
func RoleOf(cfg Config, authHeader string) string {
	switch {
	case cfg.AdminToken != "" && validBearer(authHeader, cfg.AdminToken):
		return model.RoleAdmin
	case cfg.Token != "" && validBearer(authHeader, cfg.Token):
		return model.RoleOperator
	}
	return model.RoleAnonymous
}

// mutating sono i metodi che finiscono nell'audit log.
func mutating(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// Audit registra le richieste che modificano lo stato (POST, PUT, PATCH,
// DELETE su /api/*), con l'esito, e ogni richiesta sotto /api/admin/ (anche
// GET: il backup legge tutto il database, e va saputo chi l'ha scaricato).
//
// Va registrato PRIMA di Guard: Guard interrompe con Abort le richieste che
// rifiuta, e un middleware messo dopo non le vedrebbe mai. Messo prima, Audit
// lascia lavorare la catena con c.Next() e al ritorno trova lo stato della
// risposta, che sia il 401 di Guard o il 201 del controller.
//
// Del token si salva solo il ruolo che ne deriva, della sessione SSO l'utente
// (email o subject) e il suo ruolo, del body niente.
func Audit(cfg Config, record func(model.AuditEvent)) gin.HandlerFunc {
	return func(c *gin.Context) {
		r := c.Request
		if !strings.HasPrefix(r.URL.Path, "/api/") || (!mutating(r.Method) && !OpsAdmin(r.Method, r.URL.Path)) {
			c.Next()
			return
		}
		at := time.Now().UTC()
		c.Next()
		// Guard lascia nel contesto chi ha riconosciuto; se ha rifiutato la
		// richiesta prima (Host, Origin), la credenziale si riconosce qui.
		p, ok := PrincipalOf(c)
		if !ok {
			p = Identify(cfg, r)
		}
		record(model.AuditEvent{
			At:         at,
			Method:     r.Method,
			Path:       clip(r.URL.Path, 512),
			Status:     c.Writer.Status(),
			Role:       p.Role,
			Actor:      clip(p.Actor(), 320),
			RemoteAddr: clip(c.ClientIP(), 64),
			TargetID:   clip(targetID(c), 200),
		})
	}
}

// targetID prende l'identificativo dai parametri della route. Gin li ha già
// risolti quando la catena parte, anche se poi Guard rifiuta la richiesta; su
// un percorso senza route (404) non ce ne sono.
func targetID(c *gin.Context) string {
	for _, name := range []string{"id", "triggerId", "runId"} {
		if v := c.Param(name); v != "" {
			return v
		}
	}
	if len(c.Params) > 0 {
		return c.Params[0].Value
	}
	return ""
}

// clip taglia s a n byte senza spezzare un carattere.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
