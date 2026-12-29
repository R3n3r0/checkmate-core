package auth

import (
	"fmt"
	"net"
	"net/url"
	"time"
)

// Validate è fail-closed: una configurazione incompleta o insicura impedisce
// l'avvio invece di lasciare un SSO che non protegge.
func (c *Config) Validate() error {
	iss, err := url.Parse(c.Issuer)
	if err != nil || iss.Host == "" || (iss.Scheme != "https" && iss.Scheme != "http") {
		return fmt.Errorf("OIDC_ISSUER=%q non è una URL valida", c.Issuer)
	}
	if iss.Scheme != "https" && !c.InsecureIssuer {
		return fmt.Errorf("OIDC_ISSUER deve essere https:// (OIDC_INSECURE_ISSUER=1 solo in sviluppo)")
	}
	if c.ClientID == "" {
		return fmt.Errorf("OIDC_CLIENT_ID è obbligatorio con OIDC_ISSUER")
	}
	red, err := url.Parse(c.RedirectURL)
	if c.RedirectURL == "" || err != nil || red.Host == "" {
		return fmt.Errorf("OIDC_REDIRECT_URL è obbligatorio, es. https://scanner.example.com/auth/callback")
	}
	if red.Path != "/auth/callback" {
		return fmt.Errorf("OIDC_REDIRECT_URL deve finire con /auth/callback")
	}
	switch {
	case red.Scheme == "https":
	case red.Scheme == "http" && isLoopbackHost(red.Hostname()):
		// Sviluppo: console in http su localhost, cookie senza Secure.
	default:
		return fmt.Errorf("OIDC_REDIRECT_URL deve essere https:// (http:// solo su localhost)")
	}
	if !hasScope(c.Scopes, "openid") {
		return fmt.Errorf("OIDC_SCOPES deve contenere openid")
	}
	if c.RolesClaim == "" {
		return fmt.Errorf("OIDC_ROLES_CLAIM non può essere vuoto")
	}
	if len(c.AdminGroups)+len(c.OperatorGroups)+len(c.ViewerGroups) == 0 {
		return fmt.Errorf("con OIDC serve almeno uno fra OIDC_ADMIN_GROUPS, OIDC_OPERATOR_GROUPS e OIDC_VIEWER_GROUPS: senza, nessuno può entrare")
	}
	if c.PostLogoutRedirect != "" {
		u, err := url.Parse(c.PostLogoutRedirect)
		if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname()))) {
			return fmt.Errorf("OIDC_POST_LOGOUT_REDIRECT_URL deve essere una URL https:// (http:// solo su localhost)")
		}
	}
	if c.Revalidate > 0 && c.Revalidate < time.Minute {
		return fmt.Errorf("OIDC_REVALIDATE (%s) deve essere almeno 1m, o off", c.Revalidate)
	}
	if c.SessionIdle > c.SessionMax {
		return fmt.Errorf("SESSION_IDLE (%s) non può superare SESSION_MAX (%s)", c.SessionIdle, c.SessionMax)
	}
	return nil
}

func hasScope(scopes []string, want string) bool {
	for _, s := range scopes {
		if s == want {
			return true
		}
	}
	return false
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
