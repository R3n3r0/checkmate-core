package auth

import (
	"net/http"
	"strings"

	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/model"
)

// Resolve riconosce la sessione dal cookie: è il middleware.SessionResolver
// di Guard.
func (s *Service) Resolve(r *http.Request) (middleware.Principal, bool) {
	c, err := r.Cookie(s.SessionCookieName())
	if err != nil {
		return middleware.Principal{}, false
	}
	sess, ok := s.Sessions.Lookup(c.Value)
	if !ok {
		return middleware.Principal{}, false
	}
	if s.daRicontrollare(sess) && !s.ricontrolla(r, &sess) {
		return middleware.Principal{}, false
	}
	switch sess.Role {
	case model.RoleAdmin, model.RoleOperator, model.RoleViewer:
	default:
		return middleware.Principal{}, false
	}
	p := middleware.Principal{
		Auth:    middleware.AuthOIDC,
		Role:    sess.Role,
		Subject: sess.Subject,
		Email:   sess.Email,
		Name:    sess.Name,
		// Un'email che il ricontrollo ha visto cambiare non è più quella
		// verificata della sessione.
		EmailVerified: sess.EmailVerified,
	}
	// Con i team accesi chi non è admin lavora per team, anche senza
	// nessun team (vede solo ciò che è comune).
	if s.Cfg.TeamGroupPrefix != "" && sess.Role != model.RoleAdmin {
		p.PerTeam = true
		if sess.Teams != "" {
			p.Teams = strings.Split(sess.Teams, ",")
		}
	}
	return p, true
}

// Logout chiude la sessione del cookie della richiesta, se c'è, e ritorna
// la URL del logout presso l'IdP a cui mandare il browser ("" se l'IdP non
// lo offre): senza, l'IdP resta aperto e il prossimo login entra senza
// chiedere nulla.
func (s *Service) Logout(r *http.Request) (string, error) {
	c, err := r.Cookie(s.SessionCookieName())
	if err != nil {
		return s.Provider.LogoutURL(""), nil
	}
	var hint string
	if sess, ok := s.Sessions.Lookup(c.Value); ok {
		hint = s.decifra("id", sess.TokenHash, sess.IDToken)
	}
	if err := s.Sessions.Delete(c.Value); err != nil {
		return "", err
	}
	return s.Provider.LogoutURL(hint), nil
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
