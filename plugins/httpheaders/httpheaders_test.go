package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

// headerBuoni sono gli header di una pagina configurata a dovere.
var headerBuoni = map[string]string{
	"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
	"Content-Security-Policy":   "default-src 'self'; script-src 'self' 'nonce-abc' 'unsafe-inline'; frame-ancestors 'none'",
	"X-Content-Type-Options":    "nosniff",
	"Referrer-Policy":           "strict-origin-when-cross-origin",
	"Permissions-Policy":        "camera=(), geolocation=()",
	"Server":                    "nginx",
}

func serverTLS(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	p := x509.NewCertPool()
	p.AddCert(srv.Certificate())
	originale := radiciTLS
	radiciTLS = p
	t.Cleanup(func() { radiciTLS = originale })
	return srv
}

func conHeader(header map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		for k, v := range header {
			w.Header().Set(k, v)
		}
		_, _ = w.Write([]byte("<html></html>"))
	}
}

func esegui(t *testing.T, cfg string, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := httpheaders{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg), Data: dati})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

func perChiave(t *testing.T, out plugincontract.Output) map[string]map[string]any {
	t.Helper()
	lista, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok {
		t.Fatalf("manca l'uscita findings: %v", out.Data["result"])
	}
	m := map[string]map[string]any{}
	for _, v := range lista {
		f := v.(map[string]any)
		if f["kind"] != "http-header" {
			t.Errorf("kind = %v", f["kind"])
		}
		m[f["key"].(string)] = f
	}
	return m
}

func finto(chiave string, sev plugincontract.Severity, titolo, dettaglio string, ev map[string]any) plugincontract.Finding {
	return plugincontract.Finding{Asset: "a", Kind: kindHeader, Key: chiave, Severity: sev, Title: titolo}
}

func copia(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestLimitiConfig(t *testing.T) {
	casi := map[string]string{
		`{"url":"https://esempio.it","timeout_ms":999999}`: "timeout_ms",
		`{"url":"https://esempio.it","timeout_ms":-5}`:     "timeout_ms",
		`{}`: "URL mancante",
	}
	for cfg, atteso := range casi {
		_, err := httpheaders{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg)})
		if err == nil || !strings.Contains(err.Error(), atteso) {
			t.Errorf("%s: atteso errore %q, ottenuto %v", cfg, atteso, err)
		}
	}
}

func TestManifest(t *testing.T) {
	m := (httpheaders{}).Manifest()
	var schema map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &schema); err != nil {
		t.Fatalf("schema non JSON: %v", err)
	}
	if m.Name != "http-headers" || m.Outputs[1].Type != plugincontract.TypeFindings {
		t.Fatalf("manifest = %+v", m)
	}
}

// Gli esempi passano dagli stessi controlli di Execute: timeout entro i
// limiti e, se c'è, una URL accettata da NormalizzaURL.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, httpheaders{}.Manifest(), func(cfg config) error {
		if cfg.TimeoutMs < 0 || cfg.TimeoutMs > maxTimeoutMs {
			return fmt.Errorf("timeout_ms %d fuori scala", cfg.TimeoutMs)
		}
		if u := strings.TrimSpace(cfg.URL); u != "" {
			_, err := NormalizzaURL(u)
			return err
		}
		return nil
	})
}
