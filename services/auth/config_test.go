package auth

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/model"
)

func validConfig() *Config {
	return &Config{
		Issuer:      "https://idp.example.com/realms/x",
		ClientID:    "checkmate",
		RedirectURL: "https://scanner.example.com/auth/callback",
		Scopes:      []string{"openid", "email"},
		RolesClaim:  "groups",
		AdminGroups: []string{"cm-admin"},
		SessionIdle: 8 * time.Hour,
		SessionMax:  24 * time.Hour,
	}
}

func TestValidate(t *testing.T) {
	if err := validConfig().Validate(); err != nil {
		t.Fatalf("config valida rifiutata: %v", err)
	}
	cases := map[string]func(*Config){
		"issuer http":               func(c *Config) { c.Issuer = "http://idp.example.com" },
		"issuer non url":            func(c *Config) { c.Issuer = "idp" },
		"client id mancante":        func(c *Config) { c.ClientID = "" },
		"redirect mancante":         func(c *Config) { c.RedirectURL = "" },
		"redirect http pubblico":    func(c *Config) { c.RedirectURL = "http://scanner.example.com/auth/callback" },
		"redirect percorso diverso": func(c *Config) { c.RedirectURL = "https://scanner.example.com/cb" },
		"senza openid":              func(c *Config) { c.Scopes = []string{"email"} },
		"senza gruppi":              func(c *Config) { c.AdminGroups = nil },
		"idle oltre max":            func(c *Config) { c.SessionIdle = 48 * time.Hour },
	}
	for name, mut := range cases {
		c := validConfig()
		mut(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: config accettata", name)
		}
	}
	c := validConfig()
	c.Issuer, c.InsecureIssuer = "http://127.0.0.1:9000", true
	c.RedirectURL = "http://localhost:8080/auth/callback"
	if err := c.Validate(); err != nil {
		t.Fatalf("sviluppo con OIDC_INSECURE_ISSUER=1 rifiutato: %v", err)
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("OIDC_ISSUER", "")
	if c, err := ConfigFromEnv(); c != nil || err != nil {
		t.Fatalf("senza OIDC_ISSUER l'SSO è spento: %v %v", c, err)
	}
	t.Setenv("OIDC_ISSUER", "https://login.microsoftonline.com/tid/v2.0")
	t.Setenv("OIDC_CLIENT_ID", "app")
	t.Setenv("OIDC_REDIRECT_URL", "https://scanner.example.com/auth/callback")
	t.Setenv("OIDC_SCOPES", "")
	t.Setenv("OIDC_ROLES_CLAIM", "")
	t.Setenv("OIDC_ADMIN_GROUPS", "")
	t.Setenv("OIDC_OPERATOR_GROUPS", " a , b ,")
	t.Setenv("OIDC_VIEWER_GROUPS", "")
	t.Setenv("OIDC_ALLOWED_EMAIL_DOMAINS", "Example.COM")
	t.Setenv("SESSION_IDLE", "30m")
	t.Setenv("SESSION_MAX", "")
	c, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Scopes, " ") != DefaultScopes || c.RolesClaim != "groups" || len(c.OperatorGroups) != 2 ||
		c.SessionIdle != 30*time.Minute || c.SessionMax != DefaultSessionMax || c.AllowedEmailDomains[0] != "example.com" {
		t.Fatalf("config letta male: %+v", c)
	}
	t.Setenv("SESSION_IDLE", "boh")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("SESSION_IDLE non valida accettata")
	}
}

func TestMapRoleAndEmail(t *testing.T) {
	c := validConfig()
	c.OperatorGroups = []string{"ops"}
	c.ViewerGroups = []string{"all"}
	for groups, want := range map[string]string{
		"all,cm-admin": model.RoleAdmin,
		"ops,all":      model.RoleOperator,
		"all":          model.RoleViewer,
		"CM-ADMIN":     "", // i gruppi distinguono maiuscole e minuscole
		"":             "",
	} {
		if got := c.MapRole(strings.Split(groups, ",")); got != want {
			t.Errorf("MapRole(%q) = %q, atteso %q", groups, got, want)
		}
	}
	if !c.EmailAllowed("", false) {
		t.Error("senza OIDC_ALLOWED_EMAIL_DOMAINS ogni utente passa")
	}
	c.AllowedEmailDomains = []string{"example.com"}
	for email, want := range map[string]bool{"a@example.com": true, "a@EXAMPLE.com": true, "a@evil.com": false, "a@example.com.evil": false, "nobody": false} {
		if got := c.EmailAllowed(email, true); got != want {
			t.Errorf("EmailAllowed(%q) = %v", email, got)
		}
	}
	if c.EmailAllowed("a@example.com", false) {
		t.Error("un'email non verificata non deve passare il filtro sui domini")
	}
}

func TestClaimStrings(t *testing.T) {
	claims := map[string]any{
		"groups":                        []any{"a", "b", 3},
		"realm_access":                  map[string]any{"roles": []any{"cm-admin"}},
		"hd":                            "example.com",
		"https://example.com/groups.v1": []any{"x"},
	}
	for name, want := range map[string]string{"groups": "a,b", "realm_access.roles": "cm-admin", "hd": "example.com", "https://example.com/groups.v1": "x"} {
		got, ok := claimStrings(claims, name)
		if !ok || strings.Join(got, ",") != want {
			t.Errorf("claimStrings(%q) = %v %v", name, got, ok)
		}
	}
	if _, ok := claimStrings(claims, "manca.del.tutto"); ok {
		t.Error("claim inesistente trovato")
	}
}

func TestCookies(t *testing.T) {
	s := &Service{Cfg: validConfig()}
	if s.SessionCookieName() != "__Host-checkmate_session" || s.StateCookieName() != "__Host-checkmate_oidc" {
		t.Fatalf("nomi dei cookie in https: %s %s", s.SessionCookieName(), s.StateCookieName())
	}
	ck := s.Cookie(s.SessionCookieName(), "v", 60)
	if !ck.Secure || !ck.HttpOnly || ck.Path != "/" || ck.Domain != "" || ck.SameSite != http.SameSiteLaxMode {
		t.Fatalf("attributi del cookie: %+v", ck)
	}
	s.Cfg.RedirectURL = "http://localhost:8080/auth/callback"
	if s.SessionCookieName() != "checkmate_session" || s.Cookie("x", "v", 1).Secure {
		t.Fatal("in sviluppo su http il cookie è senza prefisso e senza Secure")
	}
}

func TestMapTeams(t *testing.T) {
	c := &Config{}
	if c.MapTeams([]string{"team-web"}) != nil {
		t.Fatal("senza prefisso niente team")
	}
	c.TeamGroupPrefix = "team-"
	got := c.MapTeams([]string{"team-Web", "cm-op", "team-net", "team-", "team-non valido", "team-web"})
	if len(got) != 2 || got[0] != "net" || got[1] != "web" {
		t.Fatalf("team = %v", got)
	}
}
