package middleware

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/model"
)

// fakeSessions riconosce il cookie "s=<ruolo>" come una sessione SSO di quel
// ruolo.
func fakeSessions(r *http.Request) (Principal, bool) {
	c, err := r.Cookie("s")
	if err != nil {
		return Principal{}, false
	}
	return Principal{Role: c.Value, Email: c.Value + "@example.com", Subject: "sub-" + c.Value}, true
}

// sess costruisce gli header di una richiesta della console con la sessione
// del ruolo; extra sono coppie header/valore da sovrascrivere ("" toglie).
func sess(role string, extra ...string) map[string]string {
	h := map[string]string{"Cookie": "s=" + role, "Content-Type": "application/json", "Sec-Fetch-Site": "same-origin"}
	for i := 0; i+1 < len(extra); i += 2 {
		if extra[i+1] == "" {
			delete(h, extra[i])
		} else {
			h[extra[i]] = extra[i+1]
		}
	}
	return h
}

// TestGuardSessions verifica i ruoli delle sessioni SSO e la protezione CSRF
// delle richieste autenticate con il cookie.
func TestGuardSessions(t *testing.T) {
	cfg := Config{Token: "s3cret", AdminToken: "adm1n", Admin: PluginAdmin, AllowedHosts: LoopbackHosts,
		MultipartPaths: []string{"/api/plugins/install"}, Sessions: fakeSessions}
	noTokens := Config{Admin: PluginAdmin, AllowedHosts: LoopbackHosts, Sessions: fakeSessions,
		MultipartPaths: []string{"/api/plugins/install"}}
	mp := "multipart/form-data; boundary=b"

	cases := []struct {
		name   string
		cfg    Config
		method string
		path   string
		body   string
		hdr    map[string]string
		want   int
	}{
		{"anonimo con l'SSO", noTokens, "GET", "/api/x", "", nil, 401},
		{"anonimo con l'SSO su route admin", noTokens, "DELETE", "/api/plugins/3", "", nil, 401},
		{"viewer legge", cfg, "GET", "/api/x", "", sess("viewer"), 200},
		{"viewer non scrive", cfg, "POST", "/api/x", "{}", sess("viewer"), 403},
		{"viewer non cancella", cfg, "DELETE", "/api/plugins/3", "", sess("viewer"), 403},
		{"operator scrive", cfg, "POST", "/api/x", "{}", sess("operator"), 200},
		{"operator non installa", cfg, "POST", "/api/plugins/install", "x", sess("operator", "Content-Type", mp), 403},
		{"operator non disinstalla", cfg, "DELETE", "/api/plugins/3", "", sess("operator"), 403},
		{"operator senza ADMIN_TOKEN non installa", noTokens, "POST", "/api/plugins/install", "x", sess("operator", "Content-Type", mp), 403},
		{"admin installa", cfg, "POST", "/api/plugins/install", "x", sess("admin", "Content-Type", mp), 200},
		{"admin disinstalla", noTokens, "DELETE", "/api/plugins/3", "", sess("admin"), 200},
		{"csrf: origin estraneo", cfg, "POST", "/api/x", "{}", sess("admin", "Sec-Fetch-Site", "", "Origin", "https://evil.example"), 403},
		{"csrf: cross-site", cfg, "POST", "/api/x", "{}", sess("admin", "Sec-Fetch-Site", "cross-site"), 403},
		{"csrf: same-site", cfg, "POST", "/api/x", "{}", sess("admin", "Sec-Fetch-Site", "same-site"), 403},
		{"csrf: nessuna provenienza", cfg, "POST", "/api/x", "{}", sess("admin", "Sec-Fetch-Site", ""), 403},
		{"csrf: text/plain", cfg, "POST", "/api/x", "{}", sess("admin", "Content-Type", "text/plain"), 415},
		{"sessione con Origin giusto", cfg, "POST", "/api/x", "{}", sess("admin", "Sec-Fetch-Site", "", "Origin", "http://localhost:8080"), 200},
		{"GET con sessione senza provenienza", cfg, "GET", "/api/x", "", sess("viewer", "Sec-Fetch-Site", ""), 200},
		{"il Bearer vale più del cookie", cfg, "POST", "/api/x", "{}", sess("viewer", "Authorization", "Bearer s3cret", "Sec-Fetch-Site", ""), 200},
		{"Bearer admin con cookie operator", cfg, "DELETE", "/api/plugins/3", "", sess("operator", "Authorization", "Bearer adm1n"), 200},
		{"Bearer sbagliato con sessione valida", cfg, "GET", "/api/x", "", sess("viewer", "Authorization", "Bearer vecchio"), 200},
		{"token operativo invariato", cfg, "DELETE", "/api/plugins/3", "", map[string]string{"Authorization": "Bearer s3cret"}, 401},
		{"token sbagliato e nessuna sessione", cfg, "GET", "/api/x", "", map[string]string{"Authorization": "Bearer nope"}, 401},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := do(newRouter(tc.cfg), tc.method, tc.path, tc.body, tc.hdr); got != tc.want {
				t.Fatalf("status %d, atteso %d", got, tc.want)
			}
		})
	}
}

func TestFromEnvOIDC(t *testing.T) {
	t.Setenv("API_TOKEN", "")
	t.Setenv("ADMIN_TOKEN", "")
	t.Setenv("ALLOWED_HOSTS", "scanner.example.com")
	if _, err := FromEnv("0.0.0.0", false); err == nil {
		t.Fatal("bind pubblico senza token né SSO deve essere rifiutato")
	}
	if _, err := FromEnv("0.0.0.0", true); err != nil {
		t.Fatalf("bind pubblico con l'SSO e senza API_TOKEN deve partire: %v", err)
	}
	t.Setenv("ALLOWED_HOSTS", "")
	if _, err := FromEnv("0.0.0.0", true); err == nil {
		t.Fatal("bind pubblico senza ALLOWED_HOSTS deve essere rifiutato anche con l'SSO")
	}
}

func TestEffectiveRole(t *testing.T) {
	op := Principal{Auth: AuthToken, Role: model.RoleOperator}
	anon := Principal{Auth: AuthNone, Role: model.RoleAnonymous}
	cases := []struct {
		cfg  Config
		p    Principal
		want string
	}{
		{Config{Token: "t"}, op, model.RoleAdmin}, // senza ADMIN_TOKEN, API_TOKEN installa plugin
		{Config{Token: "t", AdminToken: "a"}, op, model.RoleOperator},
		{Config{}, anon, model.RoleAdmin},
		{Config{AdminToken: "a"}, anon, model.RoleOperator},
		{Config{Token: "t"}, anon, model.RoleAnonymous},
		{Config{Sessions: fakeSessions}, anon, model.RoleAnonymous},
		{Config{Sessions: fakeSessions}, Principal{Auth: AuthOIDC, Role: model.RoleViewer}, model.RoleViewer},
	}
	for i, c := range cases {
		if got := EffectiveRole(c.cfg, c.p); got != c.want {
			t.Errorf("caso %d: %s, atteso %s", i, got, c.want)
		}
	}
}

// TestAuditSessione verifica che l'audit log registri utente e ruolo della
// sessione, anche quando Guard rifiuta la richiesta.
func TestAuditSessione(t *testing.T) {
	cfg := Config{Admin: PluginAdmin, AllowedHosts: LoopbackHosts, Sessions: fakeSessions}
	var got []model.AuditEvent
	gin.SetMode(gin.TestMode)
	eng := gin.New()
	eng.Use(Audit(cfg, func(e model.AuditEvent) { got = append(got, e) }), Guard(cfg))
	eng.POST("/api/x", func(c *gin.Context) { c.Status(http.StatusOK) })
	do(eng, "POST", "/api/x", "{}", sess("viewer"))
	do(eng, "POST", "/api/x", "{}", sess("operator"))
	do(eng, "POST", "/api/x", "{}", sess("operator", "Sec-Fetch-Site", "cross-site"))
	if len(got) != 3 {
		t.Fatalf("eventi %d, attesi 3", len(got))
	}
	want := []struct {
		status int
		role   string
		actor  string
	}{
		{403, model.RoleViewer, "viewer@example.com"},
		{200, model.RoleOperator, "operator@example.com"},
		{403, model.RoleOperator, "operator@example.com"},
	}
	for i, w := range want {
		if got[i].Status != w.status || got[i].Role != w.role || got[i].Actor != w.actor {
			t.Errorf("evento %d: %+v, atteso %+v", i, got[i], w)
		}
	}
}
