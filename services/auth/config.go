// Package auth implementa l'accesso degli utenti con SSO: OpenID Connect con
// authorization code flow, PKCE, state e nonce, e sessioni lato server in una
// tabella del database. I token Bearer (API_TOKEN, ADMIN_TOKEN) restano per
// l'automazione e li gestisce middleware.Guard.
//
// Funziona con qualunque provider OIDC con discovery (Keycloak, Entra ID,
// Google, Authentik). Il ruolo si decide al login dai gruppi presenti nel
// claim OIDC_ROLES_CLAIM: chi non è in nessuno dei gruppi configurati non
// entra.
package auth

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"go-va-continous-scanner/helper"
)

// Default delle variabili d'ambiente.
const (
	DefaultScopes      = "openid profile email"
	DefaultRolesClaim  = "groups"
	DefaultSessionIdle = 8 * time.Hour
	DefaultSessionMax  = 24 * time.Hour
	DefaultRevalidate  = 15 * time.Minute
)

// Config è la configurazione dell'SSO.
type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string
	// RolesClaim è il claim con i gruppi. Può essere un percorso con i punti
	// per i claim annidati (Keycloak: "realm_access.roles").
	RolesClaim     string
	AdminGroups    []string
	OperatorGroups []string
	ViewerGroups   []string
	// TeamGroupPrefix, se non vuoto, accende i team: i gruppi che iniziano
	// così danno i team della persona ("checkmate-team-web" → "web"), e chi
	// non è admin vede solo i workflow e gli asset dei suoi team e quelli
	// comuni (services/accesso).
	TeamGroupPrefix string
	// AllowedEmailDomains, se non vuoto, ammette solo email verificate di
	// questi domini.
	AllowedEmailDomains []string
	// InsecureIssuer ammette un issuer http:// (solo sviluppo).
	InsecureIssuer bool
	SessionIdle    time.Duration
	SessionMax     time.Duration
	// Revalidate è ogni quanto una sessione aperta si ricontrolla con l'IdP
	// (refresh token): ruolo e team seguono i gruppi di oggi, e un utente
	// disabilitato o tolto dai gruppi esce. 0 spegne il ricontrollo
	// (OIDC_REVALIDATE=off): ruolo e team restano quelli del login.
	Revalidate time.Duration
	// PostLogoutRedirect è dove l'IdP rimanda il browser dopo il logout
	// presso di lui (RP-initiated logout); di default la console.
	PostLogoutRedirect string
}

// splitList trasforma una lista separata da virgole in una slice, senza
// elementi vuoti.
func splitList(raw string) []string {
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func durationEnv(name string, def time.Duration) (time.Duration, error) {
	raw := helper.GetEnv(name)
	if raw == "" {
		return def, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s=%q non è una durata valida (es. 8h, 30m)", name, raw)
	}
	return d, nil
}

// ConfigFromEnv legge la configurazione dall'ambiente. Ritorna nil, nil se
// OIDC_ISSUER non è impostato: l'SSO è spento.
func ConfigFromEnv() (*Config, error) {
	issuer := helper.GetEnv("OIDC_ISSUER")
	if issuer == "" {
		return nil, nil
	}
	cfg := &Config{
		Issuer:              issuer,
		ClientID:            helper.GetEnv("OIDC_CLIENT_ID"),
		ClientSecret:        helper.GetEnv("OIDC_CLIENT_SECRET"),
		RedirectURL:         helper.GetEnv("OIDC_REDIRECT_URL"),
		Scopes:              strings.Fields(helper.GetEnvOrDefault("OIDC_SCOPES", DefaultScopes).(string)),
		RolesClaim:          helper.GetEnvOrDefault("OIDC_ROLES_CLAIM", DefaultRolesClaim).(string),
		AdminGroups:         splitList(helper.GetEnv("OIDC_ADMIN_GROUPS")),
		OperatorGroups:      splitList(helper.GetEnv("OIDC_OPERATOR_GROUPS")),
		ViewerGroups:        splitList(helper.GetEnv("OIDC_VIEWER_GROUPS")),
		TeamGroupPrefix:     strings.TrimSpace(helper.GetEnv("OIDC_TEAM_GROUP_PREFIX")),
		AllowedEmailDomains: splitList(strings.ToLower(helper.GetEnv("OIDC_ALLOWED_EMAIL_DOMAINS"))),
		InsecureIssuer:      helper.GetEnv("OIDC_INSECURE_ISSUER") == "1",
	}
	var err error
	if cfg.SessionIdle, err = durationEnv("SESSION_IDLE", DefaultSessionIdle); err != nil {
		return nil, err
	}
	if cfg.SessionMax, err = durationEnv("SESSION_MAX", DefaultSessionMax); err != nil {
		return nil, err
	}
	switch raw := strings.TrimSpace(helper.GetEnv("OIDC_REVALIDATE")); raw {
	case "off", "0":
	default:
		if cfg.Revalidate, err = durationEnv("OIDC_REVALIDATE", DefaultRevalidate); err != nil {
			return nil, err
		}
	}
	cfg.PostLogoutRedirect = helper.GetEnv("OIDC_POST_LOGOUT_REDIRECT_URL")
	if cfg.PostLogoutRedirect == "" {
		if u, err := url.Parse(cfg.RedirectURL); err == nil && u.Host != "" {
			cfg.PostLogoutRedirect = u.Scheme + "://" + u.Host + "/"
		}
	}
	return cfg, cfg.Validate()
}
