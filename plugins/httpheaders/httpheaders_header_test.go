package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHeaderBuoniNessunFinding(t *testing.T) {
	srv := serverTLS(t, conHeader(headerBuoni))
	out := esegui(t, `{"url":"`+srv.URL+`/pagina"}`, nil)
	if fs := perChiave(t, out); len(fs) != 0 {
		t.Fatalf("nessun finding atteso, ottenuti %v", fs)
	}
	res := out.Data["result"].(map[string]any)
	if res["status"] != 200 || res["url"] != srv.URL+"/pagina" {
		t.Errorf("risultato = %v", res)
	}
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(out.Render, &r); err != nil || len(r.Rows) < 6 {
		t.Fatalf("render = %s", out.Render)
	}
}

func TestHeaderAssenti(t *testing.T) {
	srv := serverTLS(t, conHeader(nil))
	fs := perChiave(t, esegui(t, `{"url":"`+srv.URL+`"}`, nil))
	attese := map[string]string{
		"strict-transport-security": "medium",
		"content-security-policy":   "medium",
		"x-frame-options":           "medium",
		"x-content-type-options":    "low",
		"referrer-policy":           "info",
		"permissions-policy":        "info",
	}
	for k, sev := range attese {
		if fs[k] == nil || fs[k]["severity"] != sev {
			t.Errorf("%s = %v, attesa gravita' %s", k, fs[k], sev)
		}
	}
	for _, f := range fs {
		if f["asset"] != srv.URL+"/" {
			t.Errorf("asset = %v", f["asset"])
		}
	}
}

func TestHSTSBreve(t *testing.T) {
	h := copia(headerBuoni)
	h["Strict-Transport-Security"] = "max-age=86400"
	srv := serverTLS(t, conHeader(h))
	fs := perChiave(t, esegui(t, `{"url":"`+srv.URL+`"}`, nil))
	if f := fs["strict-transport-security"]; f == nil || f["severity"] != "low" || !strings.Contains(f["title"].(string), "1 giorni") {
		t.Fatalf("HSTS = %v", f)
	}
}

func TestCSPDebole(t *testing.T) {
	h := copia(headerBuoni)
	h["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'"
	srv := serverTLS(t, conHeader(h))
	fs := perChiave(t, esegui(t, `{"url":"`+srv.URL+`"}`, nil))
	f := fs["content-security-policy"]
	if f == nil || f["severity"] != "medium" || !strings.Contains(f["title"].(string), "unsafe-eval") {
		t.Fatalf("CSP = %v", f)
	}
	// Senza frame-ancestors torna a contare X-Frame-Options, che qui manca.
	if fs["x-frame-options"] == nil {
		t.Error("senza frame-ancestors ne' X-Frame-Options doveva esserci il finding")
	}
}

func TestValutaCSP(t *testing.T) {
	casi := []struct {
		policy []string
		sev    string // "" = nessun finding
	}{
		{[]string{"default-src 'self'"}, ""},
		{[]string{"default-src 'self' 'unsafe-inline'"}, "medium"},
		{[]string{"script-src 'self' 'sha256-abc' 'unsafe-inline'"}, ""},
		{[]string{"frame-ancestors 'none'"}, "low"},
		// Due policy: basta che una vieti unsafe-inline.
		{[]string{"script-src * 'unsafe-inline'", "script-src 'self'"}, ""},
		{[]string{"script-src * 'unsafe-inline', img-src *"}, "medium"},
	}
	for _, c := range casi {
		racc := &raccolta{}
		valutaCSP(politicheCSP(c.policy), false, racc, finto)
		got := ""
		if len(racc.findings) > 0 {
			got = string(racc.findings[0].Severity)
		}
		if got != c.sev {
			t.Errorf("%v: gravita' %q, attesa %q", c.policy, got, c.sev)
		}
	}
}

func TestXFrameOptions(t *testing.T) {
	casi := map[string]string{"DENY": "", "sameorigin": "", "ALLOW-FROM https://x": "low", "": "medium"}
	for v, sev := range casi {
		racc := &raccolta{}
		valutaFrame(v, nil, racc, finto)
		got := ""
		if len(racc.findings) > 0 {
			got = string(racc.findings[0].Severity)
		}
		if got != sev {
			t.Errorf("X-Frame-Options %q: %q, atteso %q", v, got, sev)
		}
	}
}

func TestCookie(t *testing.T) {
	srv := serverTLS(t, func(w http.ResponseWriter, _ *http.Request) {
		for k, v := range headerBuoni {
			w.Header().Set(k, v)
		}
		http.SetCookie(w, &http.Cookie{Name: "sessione", Value: "x", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.SetCookie(w, &http.Cookie{Name: "debole", Value: "y"})
		http.SetCookie(w, &http.Cookie{Name: "terzo", Value: "z", HttpOnly: true, SameSite: http.SameSiteNoneMode})
	})
	fs := perChiave(t, esegui(t, `{"url":"`+srv.URL+`"}`, nil))
	if fs["set-cookie:sessione"] != nil {
		t.Errorf("il cookie con tutti i flag non e' un finding: %v", fs["set-cookie:sessione"])
	}
	f := fs["set-cookie:debole"]
	if f == nil || f["severity"] != "medium" {
		t.Fatalf("cookie debole = %v", f)
	}
	for _, flag := range []string{"Secure", "HttpOnly", "SameSite"} {
		if !strings.Contains(f["title"].(string), flag) {
			t.Errorf("il titolo deve citare %s: %q", flag, f["title"])
		}
	}
	if f := fs["set-cookie:terzo"]; f == nil || f["severity"] != "medium" {
		t.Errorf("SameSite=None senza Secure = %v", f)
	}
}

func TestVersioniRivelate(t *testing.T) {
	h := copia(headerBuoni)
	h["Server"] = "nginx/1.24.0"
	h["X-Powered-By"] = "PHP/8.1.2"
	h["X-AspNet-Version"] = "4.0.30319"
	srv := serverTLS(t, conHeader(h))
	fs := perChiave(t, esegui(t, `{"url":"`+srv.URL+`"}`, nil))
	for _, k := range []string{"server", "x-powered-by", "x-aspnet-version"} {
		if fs[k] == nil || fs[k]["severity"] != "low" {
			t.Errorf("%s = %v", k, fs[k])
		}
	}
	if !strings.Contains(fs["server"]["title"].(string), "nginx/1.24.0") {
		t.Errorf("titolo = %v", fs["server"]["title"])
	}
}

func TestHTTPSenzaRedirect(t *testing.T) {
	chiaro := httptest.NewServer(conHeader(headerBuoni))
	defer chiaro.Close()
	fs := perChiave(t, esegui(t, `{"url":"`+chiaro.URL+`"}`, nil))
	if f := fs["https-redirect"]; f == nil || f["severity"] != "medium" {
		t.Fatalf("https-redirect = %v", f)
	}
	// In chiaro HSTS non si valuta, e Secure sui cookie nemmeno.
	if fs["strict-transport-security"] != nil {
		t.Errorf("HSTS non si valuta su http: %v", fs["strict-transport-security"])
	}
}
