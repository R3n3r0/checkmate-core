package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func newRouter(cfg Config) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(Guard(cfg))
	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	r.GET("/", ok)
	r.GET("/api/x", ok)
	r.POST("/api/x", ok)
	r.POST("/api/plugins/install", ok)
	r.DELETE("/api/plugins/:id", ok)
	r.GET("/api/plugins", ok)
	return r
}

func do(r *gin.Engine, method, path, body string, hdr map[string]string) int {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = "localhost:8080"
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w.Code
}

func TestGuard(t *testing.T) {
	base := Config{AllowedHosts: LoopbackHosts, MultipartPaths: []string{"/api/plugins/install"}}
	withToken := base
	withToken.Token = "s3cret"
	withAdmin := withToken
	withAdmin.AdminToken = "adm1n"
	withAdmin.Admin = PluginAdmin
	adminOnly := base
	adminOnly.AdminToken = "adm1n"
	adminOnly.Admin = PluginAdmin
	json := map[string]string{"Content-Type": "application/json"}
	mp := func(tok string) map[string]string {
		return map[string]string{"Content-Type": "multipart/form-data; boundary=b", "Authorization": "Bearer " + tok}
	}

	cases := []struct {
		name   string
		cfg    Config
		method string
		path   string
		body   string
		hdr    map[string]string
		want   int
	}{
		{"get senza token", base, "GET", "/api/x", "", nil, 200},
		{"post json", base, "POST", "/api/x", "{}", json, 200},
		{"post vuoto", base, "POST", "/api/x", "", nil, 200},
		{"post text/plain", base, "POST", "/api/x", "{}", map[string]string{"Content-Type": "text/plain"}, 415},
		{"multipart fuori dall'upload", base, "POST", "/api/x", "x", map[string]string{"Content-Type": "multipart/form-data; boundary=b"}, 415},
		{"multipart sull'upload", base, "POST", "/api/plugins/install", "x", map[string]string{"Content-Type": "multipart/form-data; boundary=b"}, 200},
		{"origin estraneo", base, "POST", "/api/x", "{}", map[string]string{"Content-Type": "application/json", "Origin": "https://evil.example"}, 403},
		{"origin stesso host", base, "POST", "/api/x", "{}", map[string]string{"Content-Type": "application/json", "Origin": "http://localhost:8080"}, 200},
		{"origin altra porta", base, "POST", "/api/x", "{}", map[string]string{"Content-Type": "application/json", "Origin": "http://localhost:3000"}, 403},
		{"sec-fetch cross-site", base, "GET", "/api/x", "", map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{"sec-fetch same-site", base, "GET", "/api/x", "", map[string]string{"Sec-Fetch-Site": "same-site"}, 403},
		{"dns rebinding", base, "GET", "/api/x", "", map[string]string{"Host": "attacker.example:8080"}, 403},
		{"rebinding anche sulla console", base, "GET", "/", "", map[string]string{"Host": "attacker.example"}, 403},
		{"ipv6 loopback", base, "GET", "/api/x", "", map[string]string{"Host": "[::1]:8080"}, 200},
		{"token mancante", withToken, "GET", "/api/x", "", nil, 401},
		{"token errato", withToken, "GET", "/api/x", "", map[string]string{"Authorization": "Bearer nope"}, 401},
		{"token giusto", withToken, "GET", "/api/x", "", map[string]string{"Authorization": "Bearer s3cret"}, 200},
		{"console senza token", withToken, "GET", "/", "", nil, 200},
		{"install con il token operativo", withAdmin, "POST", "/api/plugins/install", "x", mp("s3cret"), 401},
		{"install con il token admin", withAdmin, "POST", "/api/plugins/install", "x", mp("adm1n"), 200},
		{"uninstall con il token operativo", withAdmin, "DELETE", "/api/plugins/3", "", map[string]string{"Authorization": "Bearer s3cret"}, 401},
		{"uninstall con il token admin", withAdmin, "DELETE", "/api/plugins/3", "", map[string]string{"Authorization": "Bearer adm1n"}, 200},
		{"lista plugin col token operativo", withAdmin, "GET", "/api/plugins", "", map[string]string{"Authorization": "Bearer s3cret"}, 200},
		{"il token admin vale ovunque", withAdmin, "GET", "/api/x", "", map[string]string{"Authorization": "Bearer adm1n"}, 200},
		{"admin senza API_TOKEN: install chiuso", adminOnly, "POST", "/api/plugins/install", "x", map[string]string{"Content-Type": "multipart/form-data; boundary=b"}, 401},
		{"admin senza API_TOKEN: resto aperto", adminOnly, "GET", "/api/x", "", nil, 200},
		{"host jolly", Config{AllowedHosts: []string{"*"}}, "GET", "/api/x", "", map[string]string{"Host": "any.example"}, 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := do(newRouter(tc.cfg), tc.method, tc.path, tc.body, tc.hdr); got != tc.want {
				t.Fatalf("status %d, atteso %d", got, tc.want)
			}
		})
	}
}
