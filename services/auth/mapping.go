package auth

import (
	"net/url"
	"strings"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"
)

// SecureCookies dice se i cookie vanno marcati Secure con il prefisso
// __Host-: sempre, tranne in sviluppo con la console in http su loopback,
// dove il browser non salverebbe un cookie Secure.
func (c *Config) SecureCookies() bool {
	u, err := url.Parse(c.RedirectURL)
	return err != nil || u.Scheme != "http"
}

// RedirectHost è l'host (senza porta) di OIDC_REDIRECT_URL.
func (c *Config) RedirectHost() string {
	u, err := url.Parse(c.RedirectURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// MapRole sceglie il ruolo dai gruppi dell'utente: il più alto fra quelli in
// cui compare. "" se non è in nessun gruppo configurato.
func (c *Config) MapRole(groups []string) string {
	has := map[string]bool{}
	for _, g := range groups {
		has[g] = true
	}
	in := func(list []string) bool {
		for _, g := range list {
			if has[g] {
				return true
			}
		}
		return false
	}
	switch {
	case in(c.AdminGroups):
		return model.RoleAdmin
	case in(c.OperatorGroups):
		return model.RoleOperator
	case in(c.ViewerGroups):
		return model.RoleViewer
	}
	return ""
}

// MapTeams estrae i team dai gruppi dell'utente: i gruppi con
// TeamGroupPrefix, senza il prefisso, in minuscolo. Un nome che non è un
// nome di team valido si scarta; al più accesso.MaxTeam, in ordine.
func (c *Config) MapTeams(groups []string) []string {
	if c.TeamGroupPrefix == "" {
		return nil
	}
	var out []string
	for _, g := range groups {
		if !strings.HasPrefix(g, c.TeamGroupPrefix) {
			continue
		}
		if t := accesso.Normalizza(strings.TrimPrefix(g, c.TeamGroupPrefix)); t != "" {
			out = append(out, t)
		}
	}
	out = accesso.PerTeam(out).Team
	if len(out) > accesso.MaxTeam {
		out = out[:accesso.MaxTeam]
	}
	return out
}

// EmailAllowed applica OIDC_ALLOWED_EMAIL_DOMAINS. Senza la lista ogni utente
// passa (decidono i gruppi); con la lista serve un'email verificata di uno di
// quei domini.
func (c *Config) EmailAllowed(email string, verified bool) bool {
	if len(c.AllowedEmailDomains) == 0 {
		return true
	}
	if !verified {
		return false
	}
	at := strings.LastIndexByte(email, '@')
	if at < 0 {
		return false
	}
	domain := strings.ToLower(email[at+1:])
	for _, d := range c.AllowedEmailDomains {
		if domain == strings.TrimPrefix(d, "@") {
			return true
		}
	}
	return false
}
