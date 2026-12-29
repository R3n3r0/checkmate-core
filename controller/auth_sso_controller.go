package controller

import (
	"errors"
	"fmt"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/services/auth"
	"html"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
)

// safeReturn accetta solo percorsi locali della console: niente URL assolute
// né "//host" (open redirect dopo il login).
//
// Un carattere di controllo o una barra rovesciata in qualunque punto la
// rifiutano: il browser toglie TAB e a capo dalla URL, e "/\t/evil.com"
// diventerebbe "//evil.com".
func safeReturn(p string) string {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsRune(p, '\\') ||
		strings.HasPrefix(p, "/auth/") {
		return "/"
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "/"
		}
	}
	u, err := url.Parse(p)
	if err != nil || u.Scheme != "" || u.Host != "" || strings.HasPrefix(u.Path, "//") {
		return "/"
	}
	return p
}

// Login manda il browser all'identity provider.
func (a *AuthController) Login(c *gin.Context) {
	if a.svc == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSO non configurato"})
		return
	}
	authURL, state, err := a.svc.Provider.Begin(safeReturn(c.Query("next")))
	if err != nil {
		logger.LogErrorWithLine(err, "login OIDC")
		authPage(c, http.StatusBadGateway, "Accesso non disponibile", "L'identity provider non risponde. Riprova fra poco.")
		return
	}
	http.SetCookie(c.Writer, a.svc.Cookie(a.svc.StateCookieName(), state, 600))
	c.Header("Cache-Control", "no-store")
	c.Redirect(http.StatusFound, authURL)
}

// Callback riceve il browser dall'identity provider, completa il login e
// apre la sessione.
func (a *AuthController) Callback(c *gin.Context) {
	if a.svc == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSO non configurato"})
		return
	}
	// Il cookie dello state vale per un solo tentativo.
	http.SetCookie(c.Writer, a.svc.Cookie(a.svc.StateCookieName(), "", -1))
	c.Header("Cache-Control", "no-store")

	if e := c.Query("error"); e != "" {
		msg := "L'identity provider ha rifiutato l'accesso (" + e + ")."
		if d := c.Query("error_description"); d != "" {
			msg += " " + d
		}
		authPage(c, http.StatusForbidden, "Accesso negato", msg)
		return
	}
	var cookieState string
	if ck, err := c.Request.Cookie(a.svc.StateCookieName()); err == nil {
		cookieState = ck.Value
	}
	id, returnTo, err := a.svc.Provider.Finish(c.Request.Context(), cookieState, c.Query("state"), c.Query("code"))
	if err != nil {
		logger.LogErrorWithLine(err, "callback OIDC")
		if errors.Is(err, auth.ErrBadRequest) {
			authPage(c, http.StatusBadRequest, "Accesso non riuscito", err.Error())
		} else {
			authPage(c, http.StatusBadGateway, "Accesso non riuscito", "La verifica con l'identity provider non è andata a buon fine.")
		}
		return
	}
	token, sess, err := a.svc.Login(id)
	if err != nil {
		if errors.Is(err, auth.ErrForbidden) {
			logger.LogInfo(fmt.Sprintf("login OIDC rifiutato per %s (%s): %v", id.Email, id.Subject, err))
			authPage(c, http.StatusForbidden, "Accesso negato", err.Error())
			return
		}
		logger.LogErrorWithLine(err, "apertura della sessione")
		authPage(c, http.StatusInternalServerError, "Accesso non riuscito", "Errore interno nell'apertura della sessione.")
		return
	}
	logger.LogInfo(fmt.Sprintf("login OIDC: %s (%s), ruolo %s", id.Email, id.Subject, sess.Role))
	http.SetCookie(c.Writer, a.svc.Cookie(a.svc.SessionCookieName(), token, int(a.svc.Cfg.SessionMax.Seconds())))
	c.Redirect(http.StatusFound, returnTo)
}

// Logout chiude la sessione. È una POST con controllo stretto dell'origine:
// un'altra pagina non deve poter far uscire l'utente.
func (a *AuthController) Logout(c *gin.Context) {
	if a.svc == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSO non configurato"})
		return
	}
	if !middleware.DeclaredSameOrigin(c.Request) {
		c.JSON(http.StatusForbidden, gin.H{"error": "richiesta cross-origin rifiutata"})
		return
	}
	idp, err := a.svc.Logout(c.Request)
	if err != nil {
		internalError(c, err, "logout")
		return
	}
	http.SetCookie(c.Writer, a.svc.Cookie(a.svc.SessionCookieName(), "", -1))
	c.Header("Cache-Control", "no-store")
	if idp == "" {
		c.Status(http.StatusNoContent)
		return
	}
	// La console manda il browser all'IdP, che chiude la sua sessione e lo
	// rimanda a OIDC_POST_LOGOUT_REDIRECT_URL.
	c.JSON(http.StatusOK, gin.H{"logout_url": idp})
}

// authPage risponde al browser con una pagina minima: il callback è una
// navigazione, non una chiamata della console, e un JSON lì non direbbe nulla
// all'utente.
func authPage(c *gin.Context, status int, title, msg string) {
	page := fmt.Sprintf(`<!doctype html><html lang="it"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s · checkmate</title>
<body style="font-family:system-ui,sans-serif;max-width:36rem;margin:4rem auto;padding:0 1rem;line-height:1.5">
<h1 style="font-size:1.25rem">%s</h1><p>%s</p><p><a href="/">Torna alla console</a></p></body></html>`,
		html.EscapeString(title), html.EscapeString(title), html.EscapeString(msg))
	c.Data(status, "text/html; charset=utf-8", []byte(page))
}
