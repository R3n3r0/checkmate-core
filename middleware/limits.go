package middleware

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// Dimensioni massime del body. Un workflow con un CSV in linea sta in pochi
// MB; un binario di plugin in qualche decina. Senza tetto un client manda in
// memoria (o su disco temporaneo, per il multipart) quanto vuole.
const (
	MaxJSONBody   = 10 << 20
	MaxUploadBody = 256 << 20
)

// BodyLimit limita il body delle richieste: uploadPaths ammettono
// MaxUploadBody, tutto il resto MaxJSONBody. Oltre il limite la lettura
// fallisce e il controller risponde con un errore di binding.
func BodyLimit(uploadPaths ...string) gin.HandlerFunc {
	upload := map[string]bool{}
	for _, p := range uploadPaths {
		upload[p] = true
	}
	return func(c *gin.Context) {
		limit := int64(MaxJSONBody)
		if upload[c.Request.URL.Path] {
			limit = MaxUploadBody
		}
		if c.Request.ContentLength > limit {
			abort(c, http.StatusRequestEntityTooLarge, "richiesta troppo grande")
			return
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
		c.Next()
	}
}

// consoleCSP è la Content-Security-Policy della console: script solo dal
// server stesso (la build della console è incorporata, niente CDN), stili in
// linea ammessi perché React Flow, recharts e sonner impostano attributi
// style e un elemento <style>; nessun frame. Non si applica a /docs, la cui interfaccia
// Swagger usa script in linea.
const consoleCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// docsCSP è la CSP di /docs: Swagger UI ha bisogno di script in linea, ma
// può parlare solo con il server stesso e non si incornicia.
const docsCSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// hstsValue è il valore di Strict-Transport-Security: un anno, inclusi i
// sottodomini. Impostato solo sulle richieste servite in TLS, così non
// vincola un deploy su http semplice (es. dietro un reverse proxy che termina
// il TLS, dove la connessione all'app è in chiaro).
const hstsValue = "max-age=31536000; includeSubDomains"

// SecurityHeaders aggiunge gli header che impediscono di incorniciare la
// console in un'altra pagina (clickjacking) e di reinterpretare le risposte.
func SecurityHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		h := c.Writer.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		// HSTS solo se la richiesta è davvero su TLS: c.Request.TLS è nil in
		// http semplice, e X-Forwarded-Proto non è attendibile (nessun proxy
		// fidato), quindi non lo usiamo per attivarlo.
		if c.Request.TLS != nil {
			h.Set("Strict-Transport-Security", hstsValue)
		}
		if strings.HasPrefix(c.Request.URL.Path, "/docs") {
			h.Set("Content-Security-Policy", docsCSP)
		} else {
			h.Set("Content-Security-Policy", consoleCSP)
		}
		c.Next()
	}
}
