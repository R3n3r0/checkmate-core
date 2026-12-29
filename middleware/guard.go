// Package middleware contiene i controlli d'accesso dell'API.
//
// Guard chiude tre strade con cui oggi si arriva all'API senza permesso:
//
//   - nessuna autenticazione: con API_TOKEN impostato ogni richiesta a /api/*
//     deve portare "Authorization: Bearer <token>";
//   - CSRF da una pagina web visitata dall'operatore: un fetch cross-site in
//     modalità no-cors (text/plain o multipart) non fa preflight, quindi il
//     server lo eseguiva. Si rifiutano Origin estranei e Sec-Fetch-Site diverso
//     da same-origin, e i body che non sono JSON (multipart solo per l'upload);
//   - DNS rebinding: una pagina il cui dominio punta poi a 127.0.0.1 diventa
//     same-origin con l'API. Lo ferma il controllo dell'header Host.
//
// Con ADMIN_TOKEN impostato, installare e disinstallare plugin, cambiare le
// impostazioni del server (modello LLM dell'agente) e scaricare il backup
// (/api/admin/*) richiede quel token: chi ha solo API_TOKEN gestisce
// inventario e workflow, ma non può portare codice nuovo sul server, né
// dirottare la chiave LLM, né portarsi via il database intero.
//
// Con l'SSO (OIDC, services/auth) una richiesta si autentica anche con il
// cookie di una sessione, che porta il ruolo assegnato al login: admin fa
// tutto, operator tutto tranne installare e disinstallare plugin, viewer solo
// GET. Siccome il cookie il browser lo allega da solo, le richieste con la
// sessione che modificano qualcosa devono essere dichiarate same-origin.
package middleware

import (
	"mime"
	"net/http"
	"net/url"
	"strings"

	"go-va-continous-scanner/model"

	"github.com/gin-gonic/gin"
)

// Guard ritorna il middleware che applica Config.
func Guard(cfg Config) gin.HandlerFunc {
	hosts := map[string]bool{}
	anyHost := false
	for _, h := range cfg.AllowedHosts {
		if h == "*" {
			anyHost = true
		}
		hosts[strings.ToLower(h)] = true
	}
	multipart := map[string]bool{}
	for _, p := range cfg.MultipartPaths {
		multipart[p] = true
	}

	return func(c *gin.Context) {
		r := c.Request

		// Host vuoto non arriva mai da un browser (HTTP/1.1 lo impone), quindi
		// non è un vettore di rebinding: è il caso delle richieste costruite
		// in-process, come nei test.
		if !anyHost && r.Host != "" && !hosts[hostOnly(r.Host)] {
			abort(c, http.StatusForbidden, "host non consentito: imposta ALLOWED_HOSTS")
			return
		}

		if !strings.HasPrefix(r.URL.Path, "/api/") {
			c.Next()
			return
		}

		if !sameOrigin(r) {
			abort(c, http.StatusForbidden, "richiesta cross-origin rifiutata")
			return
		}

		p := Identify(cfg, r)
		c.Set(principalKey, p)

		// Il cookie di sessione parte da solo con ogni richiesta del browser,
		// il Bearer no. Con la sessione, a una richiesta che modifica qualcosa
		// non basta non essere dichiarata cross-origin: il browser deve
		// dichiararla same-origin (Sec-Fetch-Site o Origin). Un browser che
		// non manda né l'uno né l'altro viene rifiutato.
		if p.Auth == AuthOIDC && mutating(r.Method) && !declaredSameOrigin(r) {
			abort(c, http.StatusForbidden, "richiesta senza Origin rifiutata: con la sessione SSO serve una richiesta same-origin")
			return
		}

		role := EffectiveRole(cfg, p)
		switch {
		case cfg.Public != nil && cfg.Public(r.Method, r.URL.Path):
			// La credenziale è nel body: la verifica il controller.
		case cfg.Admin != nil && cfg.Admin(r.Method, r.URL.Path):
			if role != model.RoleAdmin {
				denyAdmin(c, cfg, p)
				return
			}
		case role == model.RoleAnonymous:
			c.Header("WWW-Authenticate", `Bearer realm="checkmate"`)
			msg := "token mancante o non valido"
			if cfg.Sessions != nil {
				msg = "autenticazione richiesta: accedi con SSO o usa un token API"
			}
			abort(c, http.StatusUnauthorized, msg)
			return
		case role == model.RoleViewer && !readOnly(r.Method):
			abort(c, http.StatusForbidden, "il ruolo viewer è in sola lettura")
			return
		case !p.Accesso().Tutto && FuoriDaiTeam(r.Method, r.URL.Path):
			abort(c, http.StatusForbidden, "operazione non disponibile a chi lavora per team: riguarda risorse di tutti i team")
			return
		}

		if hasBody(r) {
			mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			ok := mt == "application/json" || (mt == "multipart/form-data" && multipart[r.URL.Path])
			if !ok {
				abort(c, http.StatusUnsupportedMediaType, "content-type non supportato: usa application/json")
				return
			}
		}

		c.Next()
	}
}

// sameOrigin accetta le richieste senza indicazioni di provenienza (curl,
// script) e quelle che il browser dichiara same-origin. Origin, quando c'è,
// deve coincidere con l'host a cui la richiesta è arrivata.
func sameOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
	default:
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

// declaredSameOrigin è la versione stretta di sameOrigin, per le richieste che
// si autenticano con il cookie: il browser deve dire esplicitamente che la
// richiesta è same-origin, con Sec-Fetch-Site o con un Origin uguale all'host.
// L'assenza di entrambi, che sameOrigin accetta per curl e gli script, qui non
// basta: chi non manda il cookie (curl, script) usa il Bearer.
func declaredSameOrigin(r *http.Request) bool {
	if !sameOrigin(r) {
		return false
	}
	return r.Header.Get("Sec-Fetch-Site") == "same-origin" || r.Header.Get("Origin") != ""
}

// DeclaredSameOrigin espone il controllo stretto agli handler fuori da /api
// che usano il cookie di sessione (POST /auth/logout).
func DeclaredSameOrigin(r *http.Request) bool { return declaredSameOrigin(r) }
